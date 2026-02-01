package auth

import (
	"fmt"
	"net/http"
	"os"
	"role-auth/database"
	"role-auth/models"
	"time"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
	"github.com/google/uuid"
	"golang.org/x/crypto/bcrypt"
)

type RegisterInput struct {
	Name     string `json:"name" binding:"required"`
	Email    string `json:"email" binding:"required"`
	Password string `json:"password" binding:"required"`
}

type LoginInput struct {
	Email    string `json:"email" binding:"required"`
	Password string `json:"password" binding:"required"`
}

func Register(c *gin.Context) {

	var registerInput RegisterInput

	if err := c.ShouldBindJSON(&registerInput); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"status": 400,
			"error":  err.Error(),
		})
		return
	}

	var ExistedUser models.User
	if err := database.DB.First(&ExistedUser, "email = ?", registerInput.Email).Error; err == nil {
		c.JSON(http.StatusConflict, gin.H{
			"message": "Email already registered",
		})
		return
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(registerInput.Password), bcrypt.DefaultCost)

	if err != nil {
		c.JSON(500, gin.H{
			"status":  500,
			"message": "Error while hashing the password",
		})
	}

	user := models.User{
		Id:       uuid.New(),
		Name:     registerInput.Name,
		Email:    registerInput.Email,
		Password: string(hashedPassword),
		Role:     "user",
	}

	if err := database.DB.Create(&user).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  500,
			"message": "Internal server 500 error",
		})
		return
	}

	c.JSON(http.StatusCreated, gin.H{
		"status":  201,
		"message": "Successfully registered your account!",
	})

}

func Login(c *gin.Context) {

	var loginInput LoginInput

	if err := c.ShouldBindJSON(&loginInput); err != nil {
		c.JSON(http.StatusBadRequest, gin.H{
			"status":  400,
			"message": err.Error(),
		})
		return
	}

	var ExistedUser models.User
	if err := database.DB.First(&ExistedUser, "email = ?", loginInput.Email).Error; err != nil {
		c.JSON(http.StatusConflict, gin.H{
			"message": "Email or password invalid",
		})
		return
	}

	if err := bcrypt.CompareHashAndPassword([]byte(ExistedUser.Password), []byte(loginInput.Password)); err != nil {
		c.JSON(http.StatusUnauthorized, gin.H{
			"status":  401,
			"message": "email or password invalid",
		})
		return
	}

	// Refresh token
	refreshClaim := jwt.MapClaims{
		"userId": ExistedUser.Id.String(),
		"role":   ExistedUser.Role,
		"exp":    time.Now().Add(24 * time.Hour).Unix(),
		"iat":    time.Now().Unix(),
	}

	refreshToken := jwt.NewWithClaims(jwt.SigningMethodHS256, refreshClaim)
	signedRefreshToken, err := refreshToken.SignedString(
		[]byte(os.Getenv("REFRESH_TOKEN")),
	)

	if err != nil {
		c.JSON(500, gin.H{
			"status":  500,
			"message": "Error while generating token",
		})
		return
	}

	// Access token
	accessClaims := jwt.MapClaims{
		"userId": ExistedUser.Id.String(),
		"role":   ExistedUser.Role,
		"exp":    time.Now().Add(15 * time.Second).Unix(),
		"iat":    time.Now().Unix(),
	}
	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	signedAccessToken, err := accessToken.SignedString(
		[]byte(os.Getenv("ACCESS_TOKEN")),
	)
	if err != nil {
		c.JSON(500, gin.H{
			"status":  500,
			"message": "Error while generating token",
		})
		return
	}

	if err := database.DB.Model(&models.User{}).Where("id = ?", ExistedUser.Id).Update("refreshToken", signedRefreshToken).Error; err != nil {
		c.JSON(http.StatusInternalServerError, gin.H{
			"status":  500,
			"message": "Internal server 500 error",
		})
		return
	}

	c.SetCookie("refreshToken", signedRefreshToken, 60*60*24, "/", "", true, true)

	c.JSON(200, gin.H{
		"status":  200,
		"message": "Successfully logged into your account!",
		"data": gin.H{
			"email":       ExistedUser.Email,
			"role":        ExistedUser.Role,
			"accessToken": signedAccessToken,
		},
	})

}

func Logout(c *gin.Context) {

	// Ambil cookie refreshToken dan validasi
	refreshToken, err := c.Cookie("refreshToken")
	if err != nil {
		c.JSON(404, gin.H{
			"status":  404,
			"message": "No cookies found",
		})
		return
	}

	// Update berdasarkan refresh token
	if err := database.DB.Model(&models.User{}).Where("refreshToken = ?", refreshToken).Update("refreshToken", nil).Error; err != nil {
		c.JSON(500, gin.H{
			"status":  500,
			"message": "Internal server error",
		})
		return
	}

	// Hapus cookie
	c.SetCookie("refreshToken", "", -1, "/", "", true, true)

	// Kirim response ke klien
	c.JSON(200, gin.H{
		"status":  200,
		"message": "Successfuly logged out!",
	})

}

func RefreshToken(c *gin.Context) {
	refreshToken, err := c.Cookie("refreshToken")

	if err != nil {
		c.JSON(404, gin.H{
			"status":  404,
			"message": "No token found",
		})
		return
	}

	token, err := jwt.Parse(refreshToken, func(t *jwt.Token) (interface{}, error) {
		if _, ok := t.Method.(*jwt.SigningMethodHMAC); !ok {
			return nil, fmt.Errorf("Unexpected signing method")
		}
		return []byte(os.Getenv("REFRESH_TOKEN")), nil
	})

	if err != nil || !token.Valid {
		c.JSON(http.StatusUnauthorized, gin.H{
			"status":  401,
			"message": "Invalid refresh token",
		})
		return
	}

	claims, ok := token.Claims.(jwt.MapClaims)
	if !ok {
		c.JSON(http.StatusUnauthorized, gin.H{
			"message": "Invalid token claims",
		})
		return
	}

	userId := claims["userId"].(string)
	role := claims["role"].(string)

	// Generate access token lagi
	accessClaims := jwt.MapClaims{
		"userId": userId,
		"role":   role,
		"exp":    time.Now().Add(15 * time.Second).Unix(),
		"iat":    time.Now().Unix(),
	}

	accessToken := jwt.NewWithClaims(jwt.SigningMethodHS256, accessClaims)
	signedAccessToken, err := accessToken.SignedString(
		[]byte(os.Getenv("ACCESS_TOKEN")),
	)
	if err != nil {
		c.JSON(500, gin.H{
			"status":  500,
			"message": "Error while generating token",
		})
		return
	}

	c.JSON(200, gin.H{
		"status":  200,
		"message": "Successfully refreshed your access Token!",
		"data":    signedAccessToken,
	})

}
