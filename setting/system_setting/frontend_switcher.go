package system_setting

import (
	"slices"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/setting/config"
)

const (
	FrontendTeamStyle                = "team"
	FrontendClassicStyle             = "default" // Preserve the original built-in style's cookie and option ID.
	FrontendSwitcherDefaultStyleKey  = "frontend_switcher.default_style"
	FrontendSwitcherEnabledStylesKey = "frontend_switcher.enabled_styles"
)

type FrontendSwitcherSettings struct {
	DefaultStyle  string `json:"default_style"`
	EnabledStyles string `json:"enabled_styles"`
}

var frontendSwitcher = FrontendSwitcherSettings{DefaultStyle: FrontendTeamStyle, EnabledStyles: "*"}

func init() {
	config.GlobalConfig.Register("frontend_switcher", &frontendSwitcher)
}

func ValidateFrontendStyleID(id string) bool {
	return id == FrontendTeamStyle || id == FrontendClassicStyle
}

func ParseFrontendSwitcherEnabledStyles(raw string) ([]string, error) {
	if raw == "" || raw == "*" {
		return []string{FrontendTeamStyle, FrontendClassicStyle}, nil
	}
	var ids []string
	if err := common.UnmarshalJsonStr(raw, &ids); err != nil || len(ids) == 0 || len(ids) > 2 {
		return nil, common.NewMessage("Enabled frontend styles contain an invalid style ID")
	}
	for _, id := range ids {
		if !ValidateFrontendStyleID(id) {
			return nil, common.NewMessage("Enabled frontend styles contain an invalid style ID")
		}
	}
	return slices.Compact(ids), nil
}

func FrontendSwitcherSettingsSnapshot() (string, []string) {
	common.OptionMapRWMutex.RLock()
	cfg := frontendSwitcher
	common.OptionMapRWMutex.RUnlock()

	ids, err := ParseFrontendSwitcherEnabledStyles(cfg.EnabledStyles)
	if err != nil {
		return FrontendClassicStyle, []string{FrontendClassicStyle}
	}
	if !slices.Contains(ids, cfg.DefaultStyle) {
		return ids[0], ids
	}
	return cfg.DefaultStyle, ids
}
