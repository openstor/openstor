package bucket

import (
	"context"

	"github.com/openstor/openstor/internal/storage/types"
	objectlock "github.com/openstor/openstor/pkg/bucket/object/lock"
)

// moved from cmd/bucket-object-lock.go

// BucketObjectLockSys - map of bucket and retention configuration.
type BucketObjectLockSys struct{ owner *Sys }

// Get - Get retention configuration.
func (sys *BucketObjectLockSys) Get(bucketName string) (r objectlock.Retention, err error) {
	config, err := sys.owner.Metadata.GetObjectLockConfig(bucketName)
	if err != nil {
		if _, ok := err.(types.BucketObjectLockConfigNotFound); ok {
			return r, nil
		}
		return r, err

	}
	return config.ToRetention(), nil
}

// enforceRetentionForDeletion checks if it is appropriate to remove an
// object according to locking configuration when this is lifecycle/ bucket quota asking.
func (s *Sys) EnforceRetentionForDeletion(ctx context.Context, objInfo types.ObjectInfo) (locked bool) {
	lhold := objectlock.GetObjectLegalHoldMeta(objInfo.UserDefined)
	if lhold.Status.Valid() && lhold.Status == objectlock.LegalHoldOn {
		return true
	}

	t, err := objectlock.UTCNowNTP()
	if err != nil {
		s.deps.logger().LogIf(ctx, err)
		return true
	}
	ret, present, evalErr := objectlock.EvaluateRetention(objInfo.UserDefined, t)
	if evalErr != nil {
		return true
	}
	if present && ret.Mode.Valid() && (ret.Mode == objectlock.RetCompliance || ret.Mode == objectlock.RetGovernance) {
		if !ret.RetainUntilDate.Before(t) {
			return true
		}
	}
	return false
}
