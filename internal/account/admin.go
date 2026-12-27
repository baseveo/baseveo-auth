package account

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/baseveo/baseveo-auth/internal/audit"
	"github.com/baseveo/baseveo-go/httperror"
)

// Identity headers set by the gateway, which removes any value a client sends.
const (
	RoleHeader  = "X-Baseveo-Role"
	serviceRole = "service_role"
)

type createUserRequest struct {
	Email    string `json:"email"`
	Password string `json:"password"`
}

// adminUpdateRequest is the body of PUT /admin/users/{id}; absent fields stay as they are.
type adminUpdateRequest struct {
	Email        *string  `json:"email"`
	Password     *string  `json:"password"`
	EmailConfirm *bool    `json:"email_confirm"`
	UserMetadata Metadata `json:"user_metadata"`
	AppMetadata  Metadata `json:"app_metadata"`
	// BanDuration is a Go duration such as 24h, or none to lift a ban.
	BanDuration *string `json:"ban_duration"`
}

type generateLinkRequest struct {
	Type     string   `json:"type"`
	Email    string   `json:"email"`
	Password string   `json:"password"`
	NewEmail string   `json:"new_email"`
	Data     Metadata `json:"data"`
	// RedirectTo is the page the link opens instead of SITE_URL.
	RedirectTo string `json:"redirect_to"`
}

type generatedLinkResponse struct {
	ActionLink       string            `json:"action_link"`
	EmailOTP         string            `json:"email_otp"`
	VerificationType string            `json:"verification_type"`
	User             adminUserResponse `json:"user"`
}

type inviteRequest struct {
	Email string   `json:"email"`
	Data  Metadata `json:"data"`
	// RedirectTo is the page the invitation link opens instead of SITE_URL.
	RedirectTo string `json:"redirect_to"`
}

// liftBan is the ban_duration that lifts a ban.
const liftBan = "none"

// registerAdmin mounts the user administration routes, for the Studio and server code holding
// the service_role key.
func (handler *Handler) registerAdmin(router *http.ServeMux) {
	router.Handle("GET /admin/users", handler.requireServiceRole(handler.listUsers))
	router.Handle("POST /admin/users", handler.requireServiceRole(handler.createUser))
	router.Handle("GET /admin/users/{id}", handler.requireServiceRole(handler.getUser))
	router.Handle("PUT /admin/users/{id}", handler.requireServiceRole(handler.updateUserAsAdmin))
	router.Handle("DELETE /admin/users/{id}", handler.requireServiceRole(handler.deleteUser))
	router.Handle("DELETE /admin/users/{id}/factors/{factor_id}", handler.requireServiceRole(handler.deleteFactorAsAdmin))
	router.Handle("POST /admin/generate_link", handler.requireServiceRole(handler.generateLink))
	router.Handle("POST /invite", handler.requireServiceRole(handler.invite))
}

// errNotServiceRole refuses an administration route to any other role.
var errNotServiceRole = &ReasonError{Reason: "forbidden", Message: "user administration needs the service_role key"}

// requireServiceRole lets only service_role callers through. The gateway gives the role of
// the API key, or authenticated for a user token, so a signed-in user is refused too.
func (handler *Handler) requireServiceRole(next http.HandlerFunc) http.Handler {
	return http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		switch request.Header.Get(RoleHeader) {
		case "":
			writeError(writer, http.StatusUnauthorized, "missing_identity", "requests must come through the gateway")
		case serviceRole:
			next(writer, request)
		default:
			handler.service.recordRefusal(request.Context(), audit.AdminAccess, audit.Client, "", errNotServiceRole)
			writeError(writer, http.StatusForbidden, "forbidden", errNotServiceRole.Message)
		}
	})
}

func (handler *Handler) createUser(writer http.ResponseWriter, request *http.Request) {
	var body createUserRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	user, err := handler.service.CreateUser(request.Context(), body.Email, body.Password)
	switch {
	case writeCredentialsError(writer, err):
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusCreated, newAdminUserResponse(user))
	}
}

func (handler *Handler) getUser(writer http.ResponseWriter, request *http.Request) {
	user, err := handler.service.GetUser(request.Context(), request.PathValue("id"))
	switch {
	case errors.Is(err, ErrUserNotFound):
		writeError(writer, http.StatusNotFound, "user_not_found", ErrUserNotFound.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newAdminUserResponse(user))
	}
}

func (handler *Handler) updateUserAsAdmin(writer http.ResponseWriter, request *http.Request) {
	var body adminUpdateRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}
	update := AdminUpdate{
		Email: body.Email, Password: body.Password, ConfirmEmail: body.EmailConfirm != nil && *body.EmailConfirm,
		UserMetadata: body.UserMetadata, AppMetadata: body.AppMetadata,
	}
	if body.BanDuration != nil {
		ban, valid := banDuration(*body.BanDuration)
		if !valid {
			httperror.Write(writer, http.StatusBadRequest, httperror.Response{
				Error: "invalid_request", Reason: "invalid_duration", Parameter: "ban_duration",
				Message: "ban_duration must be a positive duration such as 24h or 30m, or none to lift the ban",
			})
			return
		}
		update.Ban = &ban
	}

	user, err := handler.service.UpdateUserAsAdmin(request.Context(), request.PathValue("id"), update)
	switch {
	case writeCredentialsError(writer, err):
	case errors.Is(err, ErrAnonymousUser):
		httperror.Write(writer, http.StatusUnprocessableEntity, httperror.Response{
			Error: "anonymous_user", Message: "an anonymous user needs an email together with a password", Parameter: "email",
		})
	case errors.Is(err, ErrUserNotFound):
		writeError(writer, http.StatusNotFound, "user_not_found", ErrUserNotFound.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, newAdminUserResponse(user))
	}
}

// deleteFactorAsAdmin removes a factor of a user who lost their device.
func (handler *Handler) deleteFactorAsAdmin(writer http.ResponseWriter, request *http.Request) {
	err := handler.service.DeleteFactorAsAdmin(request.Context(), request.PathValue("id"), request.PathValue("factor_id"))
	switch {
	case errors.Is(err, ErrUserNotFound):
		writeError(writer, http.StatusNotFound, "user_not_found", ErrUserNotFound.Error())
	case errors.Is(err, ErrFactorNotFound):
		writeError(writer, http.StatusNotFound, "factor_not_found", ErrFactorNotFound.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writer.WriteHeader(http.StatusNoContent)
	}
}

// banDuration reads ban_duration: none gives zero, which lifts the ban.
func banDuration(value string) (time.Duration, bool) {
	if value == liftBan {
		return 0, true
	}
	duration, err := time.ParseDuration(value)
	if err != nil || duration <= 0 {
		return 0, false
	}
	return duration, true
}

func (handler *Handler) generateLink(writer http.ResponseWriter, request *http.Request) {
	var body generateLinkRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	link, err := handler.service.GenerateLink(request.Context(), LinkRequest(body))
	switch {
	case errors.Is(err, ErrInvalidLinkType):
		writeUnknownLinkType(writer, body.Type)
	case errors.Is(err, ErrLinksDisabled):
		writeError(writer, http.StatusServiceUnavailable, "links_disabled", ErrLinksDisabled.Error())
	case writeCredentialsError(writer, err):
	case errors.Is(err, ErrUserNotFound):
		writeError(writer, http.StatusNotFound, "user_not_found", ErrUserNotFound.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusOK, generatedLinkResponse{
			ActionLink: link.Link, EmailOTP: link.Code, VerificationType: link.Type, User: newAdminUserResponse(link.User),
		})
	}
}

func (handler *Handler) invite(writer http.ResponseWriter, request *http.Request) {
	var body inviteRequest
	if !bodyDecoder.Decode(writer, request, &body) {
		return
	}

	user, err := handler.service.Invite(request.Context(), body.Email, body.Data, body.RedirectTo)
	switch {
	case writeEmailUnavailable(writer, err):
	case writeCredentialsError(writer, err):
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writeJSON(writer, http.StatusCreated, newAdminUserResponse(user))
	}
}

func (handler *Handler) deleteUser(writer http.ResponseWriter, request *http.Request) {
	soft, err := strconv.ParseBool(valueOr(request.URL.Query().Get("soft"), "false"))
	if err != nil {
		httperror.Write(writer, http.StatusBadRequest, httperror.Response{
			Error: "invalid_request", Reason: "invalid_boolean", Message: "soft must be true or false",
			Parameter: "soft", Expected: []string{"true", "false"},
		})
		return
	}

	err = handler.service.DeleteUser(request.Context(), request.PathValue("id"), soft)
	switch {
	case errors.Is(err, ErrUserNotFound):
		writeError(writer, http.StatusNotFound, "user_not_found", ErrUserNotFound.Error())
	case err != nil:
		writeInternalError(writer, request, err)
	default:
		writer.WriteHeader(http.StatusNoContent)
	}
}

// positiveParameter reads a query parameter that must be an integer of at least 1, or gives
// fallback when it is absent.
func positiveParameter(value string, fallback int) (int, bool) {
	if value == "" {
		return fallback, true
	}
	number, err := strconv.Atoi(value)
	if err != nil || number < 1 {
		return 0, false
	}
	return number, true
}

// valueOr gives fallback for an empty value.
func valueOr(value, fallback string) string {
	if value == "" {
		return fallback
	}
	return value
}
