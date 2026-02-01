package main

import (
	"log"
	"role-auth/database"
	"role-auth/routes/auth"

	"github.com/gin-gonic/gin"
	"github.com/joho/godotenv"
)

func main() {

	if err := godotenv.Load(); err != nil {
		log.Fatal("Error loading .env file")
	}

	database.ConnectDatabase()

	router := gin.Default()

	auth.AuthRoutes(router)

	router.GET("/", func(c *gin.Context) {
		c.JSON(200, gin.H{
			"message": "Welcome to backend side!",
		})
	})

	router.Run(":8080")

}
