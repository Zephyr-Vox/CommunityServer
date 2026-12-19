package server_test

import (
	"net/http"
	"testing"
)

// TestChannelHTTPCreateAndVisibility verifies the mounted Protocol v2 channel
// surface: canonical decimal IDs, integer versions, private read filtering,
// parent visibility, zero legacy X-Zephyr-* headers, and temporary voice
// channel creation for ordinary members.
func TestChannelHTTPCreateAndVisibility(t *testing.T) {
	app := newTestApp(t)
	_, ownerToken := activateAdmin(t, app)

	groupRec := postJSONToken(t, app, serverPath(app, "/groups"), ownerToken,
		`{"name":"Private","position":1,"visibility":"private"}`)
	if groupRec.Code != http.StatusCreated {
		t.Fatalf("create group status = %d, body = %s", groupRec.Code, groupRec.Body.String())
	}
	group := dataOf(t, groupRec)
	groupID, ok := group["id"].(string)
	if !ok || groupID == "" || group["version"] != float64(1) || group["etag"] == "" {
		t.Fatalf("group response = %v, want canonical snapshot", group)
	}
	for _, legacy := range []string{"X-Zephyr-Command-ID", "X-Zephyr-State-Cursor", "X-Zephyr-State-Epoch", "X-Zephyr-State-GEID"} {
		if groupRec.Header().Get(legacy) != "" {
			t.Fatalf("unexpected legacy header %s=%q", legacy, groupRec.Header().Get(legacy))
		}
	}

	channelRec := postJSONToken(t, app, serverPath(app, "/channels"), ownerToken,
		`{"group_id":"`+groupID+`","name":"Private Voice","mode":"voice","temporary":false,"visibility":"private","capacity":8,"position":2,"pinned":true}`)
	if channelRec.Code != http.StatusCreated {
		t.Fatalf("create channel status = %d, body = %s", channelRec.Code, channelRec.Body.String())
	}
	createdChannel := dataOf(t, channelRec)
	if createdChannel["group_id"] != groupID || createdChannel["id"] == "" || createdChannel["version"] != float64(1) || createdChannel["etag"] == "" {
		t.Fatalf("channel response = %v, want canonical snapshot", createdChannel)
	}

	if rec := getToken(t, app, serverPath(app, "/channels?group_id="+groupID), ownerToken); rec.Code != http.StatusOK {
		t.Fatalf("owner filtered channel list status = %d, body = %s", rec.Code, rec.Body.String())
	}

	registerRec := postJSON(t, app, "/api/v2/auth/local/register", `{"username":"member","password":"secret123","device_id":"member-device"}`)
	if registerRec.Code != http.StatusCreated {
		t.Fatalf("register member status = %d, body = %s", registerRec.Code, registerRec.Body.String())
	}
	memberToken, _ := dataOf(t, registerRec)["access_token"].(string)
	if memberToken == "" {
		t.Fatalf("1-RTT register missing access_token: %s", registerRec.Body.String())
	}

	groupsRec := getToken(t, app, serverPath(app, "/groups"), memberToken)
	if groupsRec.Code != http.StatusOK {
		t.Fatalf("member groups status = %d, body = %s", groupsRec.Code, groupsRec.Body.String())
	}
	groups := dataOf(t, groupsRec)
	if groups["total"] != float64(0) {
		t.Fatalf("member private groups = %v, want none", groups)
	}
	parentRec := getToken(t, app, serverPath(app, "/channels?group_id="+groupID), memberToken)
	if parentRec.Code != http.StatusNotFound {
		t.Fatalf("invisible parent status = %d, body = %s", parentRec.Code, parentRec.Body.String())
	}

	permanentRec := postJSONToken(t, app, serverPath(app, "/channels"), memberToken,
		`{"name":"Member Text","mode":"text","temporary":false,"visibility":"public","capacity":1,"position":3,"pinned":false}`)
	if permanentRec.Code != http.StatusForbidden {
		t.Fatalf("member permanent create status = %d, body = %s", permanentRec.Code, permanentRec.Body.String())
	}
	temporaryRec := postJSONToken(t, app, serverPath(app, "/channels"), memberToken,
		`{"name":"Member Voice","mode":"voice","temporary":true,"visibility":"public","capacity":1,"position":4,"pinned":false}`)
	if temporaryRec.Code != http.StatusCreated {
		t.Fatalf("member temporary create status = %d, body = %s", temporaryRec.Code, temporaryRec.Body.String())
	}
}
