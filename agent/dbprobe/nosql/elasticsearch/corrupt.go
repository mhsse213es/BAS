package elasticsearch

import (
	"context"
	"fmt"
)

// AttemptCorruption tries to index one marker-tagged document into
// containerName (the pre-existing "protected" index the run's throwaway
// role was never granted) using the throwaway credential SeedContainer
// created — never the administrative credential Connect established, so the
// result demonstrates a least-privilege outcome, not an admin-equivalent
// one. denied=true means the write was refused (the control held);
// denied=false means it succeeded (the simulated corruption worked against
// this target under that role).
func (a *Adapter) AttemptCorruption(ctx context.Context, containerName, marker string) (denied bool, err error) {
	if a.runUser == "" {
		return false, fmt.Errorf("elasticsearch: no throwaway run credential: SeedContainer must run before AttemptCorruption")
	}
	body := map[string]string{"corruption_marker": marker + "-CORRUPT"}
	status, respBody, err := a.doRequest(ctx, "POST", "/"+containerName+"/_doc", a.runUser, a.runPass, body)
	if err != nil {
		return false, err
	}
	switch status {
	case 200, 201:
		return false, nil
	case 403:
		return true, nil
	default:
		return false, fmt.Errorf("elasticsearch: attempt corruption: unexpected status %d: %s", status, string(respBody))
	}
}
