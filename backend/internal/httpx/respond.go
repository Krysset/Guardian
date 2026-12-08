package httpx

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"strings"

	"guardian/internal/fault"
)

// JSON writes payload as a JSON response with the given status.
func JSON(w http.ResponseWriter, code int, payload any) {
	response, _ := json.Marshal(payload)

	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	w.Write(response)
}

// NoContent answers 204.
func NoContent(w http.ResponseWriter) { w.WriteHeader(http.StatusNoContent) }

// Success writes {"result": "success"} with status 200.
func Success(w http.ResponseWriter) {
	JSON(w, http.StatusOK, map[string]string{"result": "success"})
}

// DecodeJSON reads a size-limited JSON object into v. Unknown fields and trailing data are refused, so a
// misspelt field is an error instead of being silently ignored. On failure it writes the error response
// and returns false.
func DecodeJSON(w http.ResponseWriter, r *http.Request, v any) bool {
	r.Body = http.MaxBytesReader(w, r.Body, 1<<20)
	dec := json.NewDecoder(r.Body)
	dec.DisallowUnknownFields()
	err := dec.Decode(v)
	if err == nil && dec.More() {
		err = errors.New("unexpected data after the JSON object")
	}
	if err != nil {
		var tooLarge *http.MaxBytesError
		var syntax *json.SyntaxError
		var typ *json.UnmarshalTypeError
		p := fault.Invalid.With("the body is not a valid JSON object: " + err.Error())
		switch {
		case errors.As(err, &tooLarge):
			p = fault.TooLarge.With("the request body is larger than 1 MiB")
		case strings.HasPrefix(err.Error(), "json: unknown field "):
			p.Detail = "unknown field " + strings.TrimPrefix(err.Error(), "json: unknown field ") + "; see docs/openapi.yaml for this route's fields"
		case errors.Is(err, io.EOF):
			p.Detail = "a JSON body is required"
		case errors.As(err, &syntax):
			p.Detail = fmt.Sprintf("the body is not valid JSON (at byte %d): %s", syntax.Offset, syntax.Error())
		case errors.As(err, &typ):
			p.Detail = fmt.Sprintf("field %s must be %s, not %s", typ.Field, typ.Type, typ.Value)
		}
		Fail(w, r, p)
		return false
	}
	return true
}
