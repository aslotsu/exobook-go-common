package httpx

import (
	"log"
	"net/http"
	"strconv"

	"github.com/gin-gonic/gin"
)

// StandardResponse represents a standard API response format.
type StandardResponse struct {
	Success bool        `json:"success"`
	Data    interface{} `json:"data,omitempty"`
	Error   string      `json:"error,omitempty"`
	Message string      `json:"message,omitempty"`
}

// PaginatedResponse represents a paginated API response.
type PaginatedResponse struct {
	Success    bool        `json:"success"`
	Data       interface{} `json:"data"`
	Page       int         `json:"page"`
	Limit      int         `json:"limit"`
	Total      int         `json:"total,omitempty"`
	HasMore    bool        `json:"has_more"`
	NextCursor string      `json:"next_cursor,omitempty"`
}

func RespondSuccess(c *gin.Context, data interface{}) {
	c.JSON(http.StatusOK, StandardResponse{
		Success: true,
		Data:    data,
	})
}

func RespondCreated(c *gin.Context, data interface{}) {
	c.JSON(http.StatusCreated, StandardResponse{
		Success: true,
		Data:    data,
		Message: "Resource created successfully",
	})
}

func RespondError(c *gin.Context, statusCode int, message string) {
	c.JSON(statusCode, StandardResponse{
		Success: false,
		Error:   message,
	})
}

func RespondValidationError(c *gin.Context, message string) {
	RespondError(c, http.StatusBadRequest, message)
}

func RespondNotFound(c *gin.Context, resource string) {
	RespondError(c, http.StatusNotFound, resource+" not found")
}

func RespondUnauthorized(c *gin.Context, message string) {
	if message == "" {
		message = "Unauthorized access"
	}
	RespondError(c, http.StatusUnauthorized, message)
}

func RespondForbidden(c *gin.Context, message string) {
	if message == "" {
		message = "Access forbidden"
	}
	RespondError(c, http.StatusForbidden, message)
}

// RespondInternalError logs message server-side and responds with a generic
// 500. The message often carries err.Error() from a database or SDK call, so it
// must never reach the client.
func RespondInternalError(c *gin.Context, message string) {
	if c.Request != nil {
		log.Printf("internal error: method=%s path=%s request_id=%q: %s",
			c.Request.Method, c.Request.URL.Path, c.GetHeader("X-Request-ID"), message)
	} else {
		log.Printf("internal error: %s", message)
	}
	RespondError(c, http.StatusInternalServerError, "internal server error")
}

func RespondPaginated(c *gin.Context, data interface{}, page, limit int, hasMore bool, nextCursor string) {
	c.JSON(http.StatusOK, PaginatedResponse{
		Success:    true,
		Data:       data,
		Page:       page,
		Limit:      limit,
		HasMore:    hasMore,
		NextCursor: nextCursor,
	})
}

func GetPaginationParams(c *gin.Context) (int, int32) {
	page := 1
	limit := int32(50)

	if pageStr := c.Query("page"); pageStr != "" {
		if parsed, err := strconv.Atoi(pageStr); err == nil && parsed > 0 {
			page = parsed
		}
	}

	if limitStr := c.Query("limit"); limitStr != "" {
		if parsed, err := strconv.ParseInt(limitStr, 10, 32); err == nil && parsed > 0 && parsed <= 100 {
			limit = int32(parsed)
		}
	}

	return page, limit
}

func GetPathParam(c *gin.Context, key string) (string, bool) {
	value := c.Param(key)
	if value == "" {
		RespondValidationError(c, key+" is required")
		return "", false
	}
	return value, true
}

func BindJSONWithValidation(c *gin.Context, obj interface{}) bool {
	if err := c.ShouldBindJSON(obj); err != nil {
		RespondValidationError(c, "Invalid request body: "+err.Error())
		return false
	}
	return true
}
