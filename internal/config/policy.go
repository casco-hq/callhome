package config

import (
	"fmt"

	"github.com/casco-hq/callhome/internal/policy"
)

// LoadPolicy resolves the active TierPolicy from AnonymousPolicy(), optional
// CALLHOME_POLICY_FILE / CALLHOME_POLICY_JSON overrides, and explicit boolean env flags.
func (c Config) LoadPolicy() (policy.TierPolicy, error) {
	pol := policy.AnonymousPolicy()

	if c.PolicyFile != "" && c.PolicyJSON != "" {
		return policy.TierPolicy{}, fmt.Errorf("specify either CALLHOME_POLICY_FILE or CALLHOME_POLICY_JSON, not both")
	}
	if c.PolicyFile != "" {
		ov, err := policy.LoadOverrideFile(c.PolicyFile)
		if err != nil {
			return policy.TierPolicy{}, err
		}
		pol, err = policy.ApplyOverride(pol, ov)
		if err != nil {
			return policy.TierPolicy{}, err
		}
	} else if c.PolicyJSON != "" {
		ov, err := policy.ParseOverrideJSON([]byte(c.PolicyJSON))
		if err != nil {
			return policy.TierPolicy{}, err
		}
		pol, err = policy.ApplyOverride(pol, ov)
		if err != nil {
			return policy.TierPolicy{}, err
		}
	}

	if c.AllowPrivateDNSAnswersSet {
		pol.AllowPrivateDNSAnswers = c.AllowPrivateDNSAnswers
	} else if c.AllowPrivateDNSAnswers {
		pol.AllowPrivateDNSAnswers = true
	}
	if c.AllowDNSRebindingSet {
		pol.AllowDNSRebinding = c.AllowDNSRebinding
	} else if c.AllowDNSRebinding {
		pol.AllowDNSRebinding = true
	}

	if err := pol.Validate(); err != nil {
		return policy.TierPolicy{}, err
	}
	return pol, nil
}
