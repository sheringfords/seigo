package reconcile

import (
	"fmt"
	"strings"

	"github.com/sheringfords/seigo/internal/config"
)

// CheckReservedMetadata refuses a write to a target with the Stripe probe that
// could set, change or erase the metadata by which the probe recognises a run.
// It holds for every write and not only for the calls that Seigo stamps: an
// update could erase the stamp of an object, which would then look absent, or
// put another run's stamp on it, which would then look done. params are the
// parameters of the call, in the body and the query string.
func CheckReservedMetadata(rc *config.ReconcileConfig, params map[string]any) error {
	if rc == nil || !strings.EqualFold(strings.TrimSpace(rc.Driver), "stripe") {
		return nil
	}
	return checkMetadata(params, StripeStampKeys(StripeMetadataKey(rc.MetadataKey)))
}

// checkMetadata looks at every "metadata" at any depth: a call can also set the
// metadata of an object that it creates on the side, as in
// payment_intent_data[metadata].
func checkMetadata(v any, reserved []string) error {
	switch v := v.(type) {
	case []any:
		for _, item := range v {
			if err := checkMetadata(item, reserved); err != nil {
				return err
			}
		}
	case map[string]any:
		for name, value := range v {
			if strings.EqualFold(name, "metadata") {
				members, ok := value.(map[string]any)
				if !ok { // an empty value erases all of it
					return fmt.Errorf("metadata must name its fields: Seigo keeps its own there, and they cannot be cleared")
				}
				for member := range members {
					for _, key := range reserved {
						if strings.EqualFold(member, key) {
							return fmt.Errorf("metadata[%s] is written by Seigo and cannot be set or cleared by the caller", key)
						}
					}
				}
			}
			if err := checkMetadata(value, reserved); err != nil {
				return err
			}
		}
	}
	return nil
}
