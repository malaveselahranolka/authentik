package flow

import (
	"context"
	"testing"

	"github.com/sirupsen/logrus"
	"github.com/stretchr/testify/assert"
	api "goauthentik.io/packages/client-go"
)

func TestFlowExecutor_AuthenticatorValidate(t *testing.T) {
	duo := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_DUO, DeviceUid: "1"}
	totp := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_TOTP, DeviceUid: "2"}
	static := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_STATIC, DeviceUid: "3"}
	webauthn := api.DeviceChallenge{DeviceClass: api.DEVICECLASSESENUM_WEBAUTHN, DeviceUid: "4"}
	duoId := int32(1)

	for _, tc := range []struct {
		name         string
		password     string
		mfaCodeBased bool
		devices      []api.DeviceChallenge
		// Expected values, no selected device means an error is expected
		selected *api.DeviceChallenge
		code     *string
		duo      *int32
	}{
		{"code_duo_totp", "foo;123456", true, []api.DeviceChallenge{duo, totp}, &totp, new("123456"), nil},
		{"code_totp_duo", "foo;123456", true, []api.DeviceChallenge{totp, duo}, &totp, new("123456"), nil},
		{"code_duo_static", "foo;bar", true, []api.DeviceChallenge{duo, static}, &static, new("bar"), nil},
		{"code_equals_password", "123456;123456", true, []api.DeviceChallenge{duo, totp}, &totp, new("123456"), nil},
		{"code_totp", "foo;123456", true, []api.DeviceChallenge{totp}, &totp, new("123456"), nil},
		{"code_duo", "foo;123456", true, []api.DeviceChallenge{duo}, &duo, nil, &duoId},
		{"no_code_duo_totp", "foo", true, []api.DeviceChallenge{duo, totp}, &duo, nil, &duoId},
		{"no_code_totp_duo", "foo", true, []api.DeviceChallenge{totp, duo}, &duo, nil, &duoId},
		{"no_code_totp", "foo", true, []api.DeviceChallenge{totp}, nil, nil, nil},
		// With code-based MFA disabled the password is not an explicit code
		{"disabled_duo_totp", "foo;123456", false, []api.DeviceChallenge{duo, totp}, &duo, nil, &duoId},
		{"disabled_totp_duo", "foo;123456", false, []api.DeviceChallenge{totp, duo}, &duo, nil, &duoId},
		{"disabled_totp", "123456", false, []api.DeviceChallenge{totp}, &totp, new("123456"), nil},
		{"code_unsupported", "foo;123456", true, []api.DeviceChallenge{webauthn}, nil, nil, nil},
		{"code_no_devices", "foo;123456", true, []api.DeviceChallenge{}, nil, nil, nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			fe := NewFlowExecutor(context.TODO(), "", api.NewConfiguration(), logrus.Fields{})
			fe.SetSecrets(tc.password, tc.mfaCodeBased)
			res, err := fe.solveChallenge_AuthenticatorValidate(&api.ChallengeTypes{
				AuthenticatorValidationChallenge: &api.AuthenticatorValidationChallenge{
					DeviceChallenges: tc.devices,
				},
			}, api.ApiFlowsExecutorSolveRequest{})
			if tc.selected == nil {
				assert.EqualError(t, err, "no compatible authenticator class found")
				return
			}
			assert.NoError(t, err)
			inner := res.AuthenticatorValidationChallengeResponseRequest
			assert.Equal(t, (*api.DeviceChallengeRequest)(tc.selected), inner.SelectedChallenge)
			assert.Equal(t, tc.code, inner.Code)
			assert.Equal(t, tc.duo, inner.Duo)
		})
	}
}
