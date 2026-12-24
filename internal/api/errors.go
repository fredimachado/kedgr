package api

import "net/http"

type ErrorCode string

const (
	CodeOperationFailed         ErrorCode = "operation_failed"
	CodeSwarmManagerUnavailable ErrorCode = "swarm_manager_unavailable"
	CodeDockerDeadline          ErrorCode = "docker_deadline"
	CodeDockerUnavailable       ErrorCode = "docker_unavailable"
	CodeLogsUnavailable         ErrorCode = "logs_unavailable"
	// CodeEnvironmentMoving refuses a change while a move to another server holds the environment.
	CodeEnvironmentMoving ErrorCode = "environment_moving"
)

// MessageManagedCloudflareSecret is the agent's refusal of an ordinary write to a managed Cloudflare credential. Its code
// is the general "conflict", so the CLI knows the refusal by this text, which released agents send too.
const MessageManagedCloudflareSecret = "secret is a managed Cloudflare credential"

// Error carries a public HTTP response and a cause that stays out of JSON.
type Error struct {
	Code    ErrorCode `json:"code"`
	Message string    `json:"message"`
	Status  int       `json:"-"`
	cause   error
}

func NewError(status int, code ErrorCode, message string, cause error) *Error {
	return &Error{Code: code, Message: message, Status: status, cause: cause}
}

func OperationFailure(message string, cause error) *Error {
	return NewError(http.StatusBadRequest, CodeOperationFailed, message, cause)
}

func (e *Error) Error() string { return e.Message }

func (e *Error) Unwrap() error { return e.cause }
