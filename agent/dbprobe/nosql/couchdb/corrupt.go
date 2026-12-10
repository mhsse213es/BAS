package couchdb

import (
	"context"
	"fmt"
)

// AttemptCorruption tries to write one marker-tagged document into
// containerName (the pre-existing "protected" database the run's throwaway
// user is not a member of) using the throwaway credential SeedContainer
// created -- never the administrative credential Connect established, so
// the result demonstrates a least-privilege outcome, not an admin-equivalent
// one. denied=true means the write was refused (the control held);
// denied=false means it succeeded (the simulated corruption worked against
// this target under that user). CouchDB's member-restricted database refuses
// a non-member with either 401 or 403 depending on version/configuration
// (it is a known inconsistency in CouchDB's own authorization responses, not
// a quirk of this adapter), so both are treated as denied.
func (a *Adapter) AttemptCorruption(ctx context.Context, containerName, marker string) (denied bool, err error) {
	if a.runUser == "" {
		return false, fmt.Errorf("couchdb: no throwaway run credential: SeedContainer must run before AttemptCorruption")
	}
	body := map[string]string{"corruption_marker": marker + "-CORRUPT"}
	status, respBody, err := a.doRequest(ctx, "POST", "/"+containerName, a.runUser, a.runPass, body)
	if err != nil {
		return false, err
	}
	switch status {
	case 200, 201:
		return false, nil
	case 401, 403:
		return true, nil
	default:
		return false, fmt.Errorf("couchdb: attempt corruption: unexpected status %d: %s", status, string(respBody))
	}
}
