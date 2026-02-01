package database

import (
	"log"
	"role-auth/models"

	"gorm.io/driver/mysql"
	"gorm.io/gorm"
)

var DB *gorm.DB

func ConnectDatabase() {

	dsn := "root:Alghifari14042004@tcp(127.0.0.1:3306)/go_role_auth?charset=utf8mb4&parseTime=True&loc=Local"

	database, err := gorm.Open(mysql.Open(dsn), &gorm.Config{})

	if err != nil {
		log.Fatal("Error while connecting to database", err.Error())
		return
	}

	log.Println("Connected to database!")

	DB = database

	DB.AutoMigrate(&models.User{})

}
