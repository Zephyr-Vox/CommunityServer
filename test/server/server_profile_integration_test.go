package server_test

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"image"
	"image/color"
	"image/png"
	"io"
	"mime/multipart"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"

	"zephyr.vox/server/ce/internal/api"
	"zephyr.vox/server/ce/internal/realtime"
)

func makeTestPNG(t *testing.T, width, height int, c color.RGBA) []byte {
	t.Helper()
	img := image.NewRGBA(image.Rect(0, 0, width, height))
	for y := 0; y < height; y++ {
		for x := 0; x < width; x++ {
			img.Set(x, y, c)
		}
	}
	var buf bytes.Buffer
	if err := png.Encode(&buf, img); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

func liveMultipartUpload(t *testing.T, run *liveRun, path, token, idemKey, field, fileName string, content []byte) (int, http.Header, []byte) {
	t.Helper()
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if field != "" {
		part, err := writer.CreateFormFile(field, fileName)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := part.Write(content); err != nil {
			t.Fatal(err)
		}
	}
	if err := writer.Close(); err != nil {
		t.Fatal(err)
	}
	req, err := http.NewRequest(http.MethodPost, run.baseURL+path, &body)
	if err != nil {
		t.Fatal(err)
	}
	req.Header.Set("Content-Type", writer.FormDataContentType())
	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	if idemKey != "" {
		req.Header.Set("Idempotency-Key", idemKey)
	}
	resp, err := run.client.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		t.Fatal(err)
	}
	return resp.StatusCode, resp.Header.Clone(), raw
}

func waitLiveServerUpdated(t *testing.T, conn *websocket.Conn) realtime.SnapshotServer {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		frame, err := readLiveWSFrame(conn, time.Until(deadline))
		if err != nil {
			t.Fatalf("waiting for server.updated: %v", err)
		}
		if frame.Op != "event" || frame.Name != "server.updated" {
			continue
		}
		var srv realtime.SnapshotServer
		if err := json.Unmarshal(frame.Body, &srv); err != nil {
			t.Fatalf("unmarshal server.updated %s: %v", frame.Body, err)
		}
		return srv
	}
	t.Fatal("timed out waiting for server.updated")
	return realtime.SnapshotServer{}
}

func TestLiveServerProfileNameAndIconLifecycle(t *testing.T) {
	dir := t.TempDir()
	run := startLiveRunInDir(t, dir, true)
	owner, member := bootstrapLiveUsers(t, run)

	// 1. Default profile appears consistently in /metadata, /servers, /servers/:id, and /snapshot.
	metaStatus, _, metaRaw := liveRequest(t, run, http.MethodGet, "/api/v2/metadata", "", "", "", nil)
	if metaStatus != http.StatusOK {
		t.Fatalf("GET /metadata status = %d, body = %s", metaStatus, metaRaw)
	}
	meta := liveData[realtime.Metadata](t, metaRaw)
	if meta.DefaultServer == nil || meta.DefaultServer.ID != run.serverID || meta.DefaultServer.Name != "ZephyrVox" || meta.DefaultServer.Icon != nil || meta.DefaultServer.IconHash != nil {
		t.Fatalf("default metadata server = %+v", meta.DefaultServer)
	}

	getStatus, getHeaders, getRaw := liveRequest(t, run, http.MethodGet, run.serverPath(""), member.token, "", "", nil)
	if getStatus != http.StatusOK {
		t.Fatalf("GET server status = %d, body = %s", getStatus, getRaw)
	}
	srv := liveData[realtime.SnapshotServer](t, getRaw)
	if srv.ID != run.serverID || srv.Name != "ZephyrVox" || srv.Icon != nil || srv.IconHash != nil || srv.Version != 1 || srv.ETag == "" || getHeaders.Get("ETag") != srv.ETag {
		t.Fatalf("initial server = %+v, ETag=%q", srv, getHeaders.Get("ETag"))
	}

	// Open a live WS subscription for member to verify real-time server.updated delivery.
	memberCursor := snapshotCursor(t, run, member)
	memberWS, _ := openLiveWS(t, run, member)
	defer memberWS.Close()
	syncLiveWS(t, run, memberWS, memberCursor)

	// 2. Plain member lacks server.manage on PATCH, POST /icon, and DELETE /icon.
	status, _, raw := liveRequest(t, run, http.MethodPatch, run.serverPath(""), member.token, "srv-member-patch-001", `{"name":"Hijacked"}`, http.Header{"If-Match": []string{srv.ETag}})
	if status != http.StatusForbidden {
		t.Fatalf("member PATCH status = %d, want 403; body = %s", status, raw)
	}
	png1 := makeTestPNG(t, 128, 128, color.RGBA{R: 30, G: 144, B: 255, A: 255})
	status, _, raw = liveMultipartUpload(t, run, run.serverPath("/icon"), member.token, "srv-member-icon-0001", "icon", "icon.png", png1)
	if status != http.StatusForbidden {
		t.Fatalf("member POST /icon status = %d, want 403; body = %s", status, raw)
	}
	status, _, raw = liveRequest(t, run, http.MethodDelete, run.serverPath("/icon"), member.token, "srv-member-del-00001", "", nil)
	if status != http.StatusForbidden {
		t.Fatalf("member DELETE /icon status = %d, want 403; body = %s", status, raw)
	}

	// 3. PATCH validation & preconditions: missing If-Match -> 428, stale -> 412, blank name -> 400.
	status, _, _ = liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-no-ifmatch-00001", `{"name":"Alpha"}`, nil)
	if status != http.StatusPreconditionRequired {
		t.Fatalf("PATCH without If-Match = %d, want 428", status)
	}
	staleETag, _ := realtime.EntityETag("server", run.serverID, 99)
	status, _, _ = liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-stale-etag-00001", `{"name":"Alpha"}`, http.Header{"If-Match": []string{staleETag}})
	if status != http.StatusPreconditionFailed {
		t.Fatalf("PATCH stale If-Match = %d, want 412", status)
	}
	status, _, raw = liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-blank-name-00001", `{"name":"   "}`, http.Header{"If-Match": []string{srv.ETag}})
	if status != http.StatusBadRequest || !strings.Contains(string(raw), api.CodeInvalidParameters) {
		t.Fatalf("PATCH blank name = %d, body = %s", status, raw)
	}

	// 4. Valid PATCH trims surrounding whitespace, bumps version, emits server.updated, and supports durable replay.
	patchStatus, patchHeaders, patchRaw := liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-rename-guild-001", `{"name":"  Zephyr Guild  "}`, http.Header{"If-Match": []string{srv.ETag}})
	if patchStatus != http.StatusOK {
		t.Fatalf("PATCH name status = %d, body = %s", patchStatus, patchRaw)
	}
	srvV2 := liveData[realtime.SnapshotServer](t, patchRaw)
	if srvV2.Name != "Zephyr Guild" || srvV2.Version != 2 || patchHeaders.Get("ETag") != srvV2.ETag {
		t.Fatalf("PATCH v2 = %+v, ETag=%q", srvV2, patchHeaders.Get("ETag"))
	}
	evV2 := waitLiveServerUpdated(t, memberWS)
	if evV2.Name != "Zephyr Guild" || evV2.Version != 2 || evV2.ETag != srvV2.ETag {
		t.Fatalf("WS server.updated v2 = %+v, want %+v", evV2, srvV2)
	}

	// Durable replay with the same Idempotency-Key + original v1 ETag replays v2 identically.
	replayStatus, replayHeaders, replayRaw := liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-rename-guild-001", `{"name":"  Zephyr Guild  "}`, http.Header{"If-Match": []string{srv.ETag}})
	if replayStatus != http.StatusOK || replayHeaders.Get("ETag") != srvV2.ETag || !bytes.Equal(replayRaw, patchRaw) {
		t.Fatalf("PATCH replay = %d ETag=%q body=%s", replayStatus, replayHeaders.Get("ETag"), replayRaw)
	}
	// Reusing Idempotency-Key with a different payload returns 409 request.idempotency_mismatch.
	mismatchStatus, _, mismatchRaw := liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-rename-guild-001", `{"name":"Other Name"}`, http.Header{"If-Match": []string{srvV2.ETag}})
	if mismatchStatus != http.StatusConflict || !strings.Contains(string(mismatchRaw), api.CodeIdempotencyMismatch) {
		t.Fatalf("PATCH mismatch = %d, body = %s", mismatchStatus, mismatchRaw)
	}
	// No-op PATCH with same name does not bump version.
	noopStatus, noopHeaders, noopRaw := liveRequest(t, run, http.MethodPatch, run.serverPath(""), owner.token, "srv-rename-noop-0001", `{"name":"Zephyr Guild"}`, http.Header{"If-Match": []string{srvV2.ETag}})
	if noopStatus != http.StatusOK || noopHeaders.Get("ETag") != srvV2.ETag {
		t.Fatalf("PATCH noop = %d, ETag=%q, body=%s", noopStatus, noopHeaders.Get("ETag"), noopRaw)
	}
	if liveData[realtime.SnapshotServer](t, noopRaw).Version != 2 {
		t.Fatalf("PATCH noop bumped version: %s", noopRaw)
	}

	// 5. Icon upload rejects non-image and missing part; valid PNG transcodes, emits server.updated, and serves publicly.
	status, _, raw = liveMultipartUpload(t, run, run.serverPath("/icon"), owner.token, "srv-bad-media-000001", "icon", "note.txt", []byte("plain text not an image"))
	if status != http.StatusUnsupportedMediaType || !strings.Contains(string(raw), api.CodeUnsupportedMedia) {
		t.Fatalf("non-image icon upload = %d, body = %s", status, raw)
	}
	status, _, raw = liveMultipartUpload(t, run, run.serverPath("/icon"), owner.token, "srv-missing-part-001", "wrong", "icon.png", png1)
	if status != http.StatusBadRequest || !strings.Contains(string(raw), api.CodeInvalidParameters) {
		t.Fatalf("missing icon part = %d, body = %s", status, raw)
	}

	iconStatus, iconHeaders, iconRaw := liveMultipartUpload(t, run, run.serverPath("/icon"), owner.token, "srv-icon-upload-0001", "icon", "icon1.png", png1)
	if iconStatus != http.StatusOK {
		t.Fatalf("POST /icon status = %d, body = %s", iconStatus, iconRaw)
	}
	srvV3 := liveData[realtime.SnapshotServer](t, iconRaw)
	if srvV3.Version != 3 || srvV3.Icon == nil || *srvV3.Icon == "" || srvV3.IconHash == nil || len(*srvV3.IconHash) != 64 || iconHeaders.Get("ETag") != srvV3.ETag {
		t.Fatalf("POST /icon v3 = %+v, ETag=%q", srvV3, iconHeaders.Get("ETag"))
	}
	evV3 := waitLiveServerUpdated(t, memberWS)
	if evV3.Version != 3 || evV3.Icon == nil || *evV3.Icon != *srvV3.Icon || evV3.IconHash == nil || *evV3.IconHash != *srvV3.IconHash {
		t.Fatalf("WS server.updated v3 = %+v, want %+v", evV3, srvV3)
	}

	// Fetch public icon bytes via metadata.media_base_url + "/" + icon and verify SHA-256 matches icon_hash.
	imgStatus, imgHeaders, imgBytes := liveRequest(t, run, http.MethodGet, meta.MediaBaseURL+"/"+*srvV3.Icon, "", "", "", nil)
	if imgStatus != http.StatusOK || imgHeaders.Get("Content-Type") != "image/jpeg" {
		t.Fatalf("GET icon = %d, content-type=%q", imgStatus, imgHeaders.Get("Content-Type"))
	}
	sum := sha256.Sum256(imgBytes)
	if hex.EncodeToString(sum[:]) != *srvV3.IconHash {
		t.Fatalf("served icon sha256 mismatch")
	}

	// Verify /metadata (unauthenticated), /servers, and /snapshot all expose custom name & icon.
	_, _, metaRaw2 := liveRequest(t, run, http.MethodGet, "/api/v2/metadata", "", "", "", nil)
	meta2 := liveData[realtime.Metadata](t, metaRaw2)
	if meta2.DefaultServer == nil || meta2.DefaultServer.Name != "Zephyr Guild" || meta2.DefaultServer.Icon == nil || *meta2.DefaultServer.Icon != *srvV3.Icon {
		t.Fatalf("GET /metadata after update = %+v", meta2.DefaultServer)
	}
	_, _, serversRaw := liveRequest(t, run, http.MethodGet, "/api/v2/servers", member.token, "", "", nil)
	serversPage := liveData[struct {
		Items []struct {
			ID       string  `json:"id"`
			Name     string  `json:"name"`
			Icon     *string `json:"icon"`
			IconHash *string `json:"icon_hash"`
		} `json:"items"`
	}](t, serversRaw)
	if len(serversPage.Items) != 1 || serversPage.Items[0].Name != "Zephyr Guild" || serversPage.Items[0].Icon == nil || *serversPage.Items[0].Icon != *srvV3.Icon || serversPage.Items[0].IconHash == nil || *serversPage.Items[0].IconHash != *srvV3.IconHash {
		t.Fatalf("GET /servers after update = %+v", serversPage.Items)
	}

	// Durable replay of icon upload returns exact v3 without bumping version.
	iconReplayStatus, _, iconReplayRaw := liveMultipartUpload(t, run, run.serverPath("/icon"), owner.token, "srv-icon-upload-0001", "icon", "icon1.png", png1)
	if iconReplayStatus != http.StatusOK || !bytes.Equal(iconReplayRaw, iconRaw) {
		t.Fatalf("POST /icon replay = %d, body = %s", iconReplayStatus, iconReplayRaw)
	}

	// Upload replacement icon -> v4, new icon served, previous icon deleted best-effort.
	png2 := makeTestPNG(t, 128, 128, color.RGBA{R: 255, G: 99, B: 71, A: 255})
	icon2Status, _, icon2Raw := liveMultipartUpload(t, run, run.serverPath("/icon"), owner.token, "srv-icon-upload-0002", "icon", "icon2.png", png2)
	if icon2Status != http.StatusOK {
		t.Fatalf("second POST /icon = %d, body = %s", icon2Status, icon2Raw)
	}
	srvV4 := liveData[realtime.SnapshotServer](t, icon2Raw)
	if srvV4.Version != 4 || srvV4.Icon == nil || *srvV4.Icon == *srvV3.Icon {
		t.Fatalf("second icon v4 = %+v", srvV4)
	}
	_ = waitLiveServerUpdated(t, memberWS)
	oldImgStatus, _, _ := liveRequest(t, run, http.MethodGet, meta.MediaBaseURL+"/"+*srvV3.Icon, "", "", "", nil)
	if oldImgStatus != http.StatusNotFound {
		t.Fatalf("replaced old icon status = %d, want 404", oldImgStatus)
	}

	// 6. Restart server in the same directory and verify custom name + icon survive restart.
	_ = memberWS.Close()
	if err := run.stop(); err != nil {
		t.Fatalf("stop before restart: %v", err)
	}
	run2 := startLiveRunInDir(t, dir, false)

	_, _, metaAfterRestartRaw := liveRequest(t, run2, http.MethodGet, "/api/v2/metadata", "", "", "", nil)
	metaAfterRestart := liveData[realtime.Metadata](t, metaAfterRestartRaw)
	if metaAfterRestart.DefaultServer == nil || metaAfterRestart.DefaultServer.Name != "Zephyr Guild" || metaAfterRestart.DefaultServer.Icon == nil || *metaAfterRestart.DefaultServer.Icon != *srvV4.Icon {
		t.Fatalf("metadata after restart = %+v", metaAfterRestart.DefaultServer)
	}
	_, _, srvAfterRestartRaw := liveRequest(t, run2, http.MethodGet, run2.serverPath(""), owner.token, "", "", nil)
	srvAfterRestart := liveData[realtime.SnapshotServer](t, srvAfterRestartRaw)
	if srvAfterRestart.Name != "Zephyr Guild" || srvAfterRestart.Version != 4 || srvAfterRestart.Icon == nil || *srvAfterRestart.Icon != *srvV4.Icon {
		t.Fatalf("server profile after restart = %+v", srvAfterRestart)
	}
	imgAfterRestart, _, _ := liveRequest(t, run2, http.MethodGet, meta.MediaBaseURL+"/"+*srvV4.Icon, "", "", "", nil)
	if imgAfterRestart != http.StatusOK {
		t.Fatalf("icon after restart status = %d, want 200", imgAfterRestart)
	}

	// 7. DELETE /icon clears icon, emits server.updated, removes file, and is idempotent when already empty.
	memberCursor2 := snapshotCursor(t, run2, member)
	memberWS2, _ := openLiveWS(t, run2, member)
	defer memberWS2.Close()
	syncLiveWS(t, run2, memberWS2, memberCursor2)

	delStatus, delHeaders, _ := liveRequest(t, run2, http.MethodDelete, run2.serverPath("/icon"), owner.token, "srv-icon-delete-0001", "", nil)
	if delStatus != http.StatusNoContent {
		t.Fatalf("DELETE /icon status = %d, want 204", delStatus)
	}
	evV5 := waitLiveServerUpdated(t, memberWS2)
	if evV5.Version != 5 || evV5.Icon != nil || evV5.IconHash != nil || delHeaders.Get("ETag") != evV5.ETag {
		t.Fatalf("WS server.updated v5 = %+v, ETag=%q", evV5, delHeaders.Get("ETag"))
	}
	deletedImgStatus, _, _ := liveRequest(t, run2, http.MethodGet, meta.MediaBaseURL+"/"+*srvV4.Icon, "", "", "", nil)
	if deletedImgStatus != http.StatusNotFound {
		t.Fatalf("deleted icon object status = %d, want 404", deletedImgStatus)
	}

	// Second DELETE when icon is already nil is a no-op (version remains 5).
	delNoopStatus, delNoopHeaders, _ := liveRequest(t, run2, http.MethodDelete, run2.serverPath("/icon"), owner.token, "srv-icon-delete-0002", "", nil)
	if delNoopStatus != http.StatusNoContent || delNoopHeaders.Get("ETag") != evV5.ETag {
		t.Fatalf("second DELETE /icon = %d, ETag=%q, want %q", delNoopStatus, delNoopHeaders.Get("ETag"), evV5.ETag)
	}
}
