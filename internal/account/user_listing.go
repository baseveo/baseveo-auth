package account

import (
	"net/http"
	"net/url"
	"slices"
	"strconv"
	"time"

	"github.com/baseveo/baseveo-go/httperror"
	"github.com/baseveo/baseveo-go/suggest"
)

// UserSort is what orders a list of users.
type UserSort string

// The sorts of a list of users, as GET /admin/users takes them.
const (
	SortByCreatedAt    UserSort = "created_at"
	SortByLastSignInAt UserSort = "last_sign_in_at"
	SortByEmail        UserSort = "email"
)

const (
	defaultUsersPerPage = 50
	maximumUsersPerPage = 1000
)

const (
	ascending  = "asc"
	descending = "desc"
)

// UserQuery selects a page of users. Softly deleted users are left out.
type UserQuery struct {
	// EmailContains keeps the users whose email holds this lowercase text; empty keeps all.
	EmailContains string
	// Anonymous keeps only anonymous users when true, only the others when false; nil keeps all.
	Anonymous *bool
	// Banned keeps only the users banned at Now when true, only the others when false.
	Banned *bool
	Now    time.Time
	// Provider keeps the users with an identity at this OAuth provider or, for EmailProvider,
	// those who have none and have a password or a confirmed address. Empty keeps all.
	Provider string
	// Sort is SortByCreatedAt when empty. The newest come first, or the last of the alphabet;
	// Ascending gives exactly the reverse. Users who never signed in count as the earliest to
	// have done so, and those without an address as after the last address.
	Sort      UserSort
	Ascending bool
	Limit     int
	Offset    int
}

// readUserQuery reads the parameters of GET /admin/users, or gives the error to answer with.
func readUserQuery(parameters url.Values, providers []string) (UserQuery, *httperror.Response) {
	page, valid := positiveParameter(parameters.Get("page"), 1)
	if !valid {
		return UserQuery{}, &httperror.Response{
			Error: "invalid_request", Reason: "invalid_integer", Message: "page must be a positive integer", Parameter: "page",
		}
	}
	perPage, valid := positiveParameter(parameters.Get("per_page"), defaultUsersPerPage)
	if !valid || perPage > maximumUsersPerPage {
		return UserQuery{}, &httperror.Response{
			Error: "invalid_request", Reason: "invalid_integer",
			Message: "per_page must be an integer from 1 to " + strconv.Itoa(maximumUsersPerPage), Parameter: "per_page",
		}
	}
	anonymous, refusal := booleanParameter(parameters, "anonymous")
	if refusal != nil {
		return UserQuery{}, refusal
	}
	banned, refusal := booleanParameter(parameters, "banned")
	if refusal != nil {
		return UserQuery{}, refusal
	}
	sort, refusal := choiceParameter(parameters, "sort", string(SortByCreatedAt), string(SortByLastSignInAt), string(SortByEmail))
	if refusal != nil {
		return UserQuery{}, refusal
	}
	order, refusal := choiceParameter(parameters, "order", descending, ascending)
	if refusal != nil {
		return UserQuery{}, refusal
	}
	provider := parameters.Get("provider")
	if accepted := append([]string{EmailProvider}, providers...); provider != "" && !slices.Contains(accepted, provider) {
		return UserQuery{}, &httperror.Response{
			Error: "unsupported_provider", Message: "provider must be email or a configured OAuth provider",
			Parameter: "provider", Expected: accepted, Suggestion: suggest.Closest(provider, accepted),
		}
	}
	return UserQuery{
		EmailContains: parameters.Get("email"), Anonymous: anonymous, Banned: banned, Provider: provider,
		Sort: UserSort(sort), Ascending: order == ascending,
		Limit: perPage, Offset: (page - 1) * perPage,
	}, nil
}

// booleanParameter reads an optional true or false; nil when the parameter is absent.
func booleanParameter(parameters url.Values, name string) (*bool, *httperror.Response) {
	value := parameters.Get(name)
	if value == "" {
		return nil, nil
	}
	parsed, err := strconv.ParseBool(value)
	if err != nil {
		return nil, &httperror.Response{
			Error: "invalid_request", Reason: "invalid_boolean", Message: name + " must be true or false",
			Parameter: name, Expected: []string{"true", "false"},
		}
	}
	return &parsed, nil
}

// choiceParameter reads one of the accepted values; the first is the default.
func choiceParameter(parameters url.Values, name string, accepted ...string) (string, *httperror.Response) {
	value := parameters.Get(name)
	if value == "" {
		return accepted[0], nil
	}
	if !slices.Contains(accepted, value) {
		return "", &httperror.Response{
			Error: "invalid_request", Reason: "unknown_value", Message: name + " does not take this value",
			Parameter: name, Expected: accepted, Suggestion: suggest.Closest(value, accepted),
		}
	}
	return value, nil
}

func (handler *Handler) listUsers(writer http.ResponseWriter, request *http.Request) {
	query, refusal := readUserQuery(request.URL.Query(), handler.service.OAuthProviderNames())
	if refusal != nil {
		httperror.Write(writer, http.StatusBadRequest, *refusal)
		return
	}
	found, err := handler.service.ListUsers(request.Context(), query)
	if err != nil {
		writeInternalError(writer, request, err)
		return
	}
	response := usersResponse{Users: make([]adminUserResponse, len(found.Users)), Total: found.Total}
	for index, user := range found.Users {
		response.Users[index] = newAdminUserResponse(user)
	}
	writeJSON(writer, http.StatusOK, response)
}

type usersResponse struct {
	Users []adminUserResponse `json:"users"`
	Total int                 `json:"total"`
}

// adminUserResponse is a user as the administration routes show them.
type adminUserResponse struct {
	userResponse
	Identities []identityResponse `json:"identities"`
}

// identityResponse leaves out who the user is at the provider.
type identityResponse struct {
	Provider     string    `json:"provider"`
	CreatedAt    time.Time `json:"created_at"`
	LastSignInAt time.Time `json:"last_sign_in_at"`
}

func newAdminUserResponse(user User) adminUserResponse {
	response := adminUserResponse{userResponse: newUserResponse(user), Identities: make([]identityResponse, len(user.Identities))}
	for index, identity := range user.Identities {
		response.Identities[index] = identityResponse{
			Provider: identity.Provider, CreatedAt: identity.CreatedAt.UTC(), LastSignInAt: identity.LastSignInAt.UTC(),
		}
	}
	return response
}
