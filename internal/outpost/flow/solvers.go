package flow

import (
	"errors"
	"strconv"

	api "goauthentik.io/packages/client-go"
)

func (fe *FlowExecutor) solveChallenge_Identification(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	r := api.NewIdentificationChallengeResponseRequest()
	r.SetUidField(fe.getAnswer(StageIdentification))
	r.SetPassword(fe.getAnswer(StagePassword))
	return api.IdentificationChallengeResponseRequestAsFlowChallengeResponseRequest(r), nil
}

func (fe *FlowExecutor) solveChallenge_Password(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	r := api.NewPasswordChallengeResponseRequest(fe.getAnswer(StagePassword))
	return api.PasswordChallengeResponseRequestAsFlowChallengeResponseRequest(r), nil
}

func (fe *FlowExecutor) solveChallenge_UserLogin(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	r := api.NewUserLoginChallengeResponseRequest(true)
	return api.UserLoginChallengeResponseRequestAsFlowChallengeResponseRequest(r), nil
}

func (fe *FlowExecutor) solveChallenge_AuthenticatorValidate(challenge *api.ChallengeTypes, req api.ApiFlowsExecutorSolveRequest) (api.FlowChallengeResponseRequest, error) {
	// We only support duo and code-based authenticators, check if that's allowed
	var duoChallenge, codeChallenge *api.DeviceChallenge
	code := fe.getAnswer(StageAuthenticatorValidate)
	for _, devCh := range challenge.AuthenticatorValidationChallenge.DeviceChallenges {
		switch devCh.DeviceClass {
		case api.DEVICECLASSESENUM_DUO:
			duoChallenge = &devCh
		case api.DEVICECLASSESENUM_STATIC, api.DEVICECLASSESENUM_TOTP:
			// Only use code-based devices if we have a code in the entered password
			if codeChallenge == nil && code != "" {
				codeChallenge = &devCh
			}
		}
	}
	inner := api.NewAuthenticatorValidationChallengeResponseRequest()
	switch {
	// Prefer push devices, unless a code was explicitly given
	case codeChallenge != nil && (duoChallenge == nil || fe.explicitCode):
		inner.SelectedChallenge = (*api.DeviceChallengeRequest)(codeChallenge)
		inner.Code = &code
	case duoChallenge != nil:
		devId, err := strconv.ParseInt(duoChallenge.DeviceUid, 10, 32)
		if err != nil {
			return api.FlowChallengeResponseRequest{}, errors.New("failed to convert duo device id to int")
		}
		devId32 := int32(devId)
		inner.SelectedChallenge = (*api.DeviceChallengeRequest)(duoChallenge)
		inner.Duo = &devId32
	default:
		return api.FlowChallengeResponseRequest{}, errors.New("no compatible authenticator class found")
	}
	return api.AuthenticatorValidationChallengeResponseRequestAsFlowChallengeResponseRequest(inner), nil
}
