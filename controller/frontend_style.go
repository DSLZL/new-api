package controller

import (
	"net/http"
	"slices"

	"github.com/QuantumNous/new-api/common"
	"github.com/QuantumNous/new-api/model"
	"github.com/QuantumNous/new-api/setting/system_setting"
	"github.com/gin-gonic/gin"
)

const frontendStyleCookie = "new_api_frontend"

func GetFrontendStyles(c *gin.Context) {
	defaultStyle, enabled := system_setting.FrontendSwitcherSettingsSnapshot()
	active, _ := c.Cookie(frontendStyleCookie)
	if !slices.Contains(enabled, active) {
		active = defaultStyle
	}
	styles := make([]gin.H, 0, len(enabled))
	for _, id := range enabled {
		styles = append(styles, gin.H{"id": id})
	}
	common.ApiSuccess(c, gin.H{
		"active":        active,
		"default_style": defaultStyle,
		"styles":        styles,
	})
}

func SelectFrontendStyle(c *gin.Context) {
	var req struct {
		ID string `json:"id"`
	}
	if err := common.DecodeJson(c.Request.Body, &req); err != nil {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	_, enabled := system_setting.FrontendSwitcherSettingsSnapshot()
	if !slices.Contains(enabled, req.ID) {
		common.ApiErrorT(c, "Frontend style is not available or disabled")
		return
	}
	http.SetCookie(c.Writer, &http.Cookie{
		Name: frontendStyleCookie, Value: req.ID, Path: "/", MaxAge: 31536000,
		HttpOnly: true, SameSite: http.SameSiteLaxMode, Secure: common.SessionCookieSecure,
	})
	common.ApiSuccess(c, gin.H{"active": req.ID})
}

func GetAdminFrontendStyles(c *gin.Context) {
	defaultStyle, enabled := system_setting.FrontendSwitcherSettingsSnapshot()
	common.ApiSuccess(c, gin.H{
		"default_style":  defaultStyle,
		"allow_all":      len(enabled) == 2,
		"enabled_styles": enabled,
	})
}

func UpdateAdminFrontendConfig(c *gin.Context) {
	var req struct {
		DefaultStyle  string   `json:"default_style"`
		AllowAll      bool     `json:"allow_all"`
		EnabledStyles []string `json:"enabled_styles"`
	}
	if err := common.DecodeJson(c.Request.Body, &req); err != nil {
		common.ApiErrorT(c, "Invalid parameters")
		return
	}
	raw := "*"
	if !req.AllowAll {
		encoded, err := common.Marshal(req.EnabledStyles)
		if err != nil {
			common.ApiError(c, err)
			return
		}
		raw = string(encoded)
	}
	enabled, err := system_setting.ParseFrontendSwitcherEnabledStyles(raw)
	if err != nil {
		common.ApiError(c, err)
		return
	}
	if !slices.Contains(enabled, req.DefaultStyle) {
		common.ApiErrorT(c, "Default frontend style must be a valid enabled style")
		return
	}
	if err := model.UpdateOptionsBulk(map[string]string{
		system_setting.FrontendSwitcherDefaultStyleKey:  req.DefaultStyle,
		system_setting.FrontendSwitcherEnabledStylesKey: raw,
	}); err != nil {
		common.ApiError(c, err)
		return
	}
	GetAdminFrontendStyles(c)
}
