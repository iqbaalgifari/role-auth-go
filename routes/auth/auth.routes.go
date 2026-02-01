package auth

import (
	"role-auth/controllers/auth"

	"github.com/gin-gonic/gin"
)

func AuthRoutes(router *gin.Engine) {
	route := router.Group("/auth")
	{
		route.POST("/register", auth.Register)
		route.POST("/login", auth.Login)
		route.DELETE("/logout", auth.Logout)
	}
}
