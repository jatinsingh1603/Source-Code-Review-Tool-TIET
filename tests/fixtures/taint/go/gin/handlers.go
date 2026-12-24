package handlers

import (
	"net/http"
	"os/exec"

	"github.com/gin-gonic/gin"
	"github.com/jmoiron/sqlx"
	"gorm.io/gorm"
)

type Filter struct {
	Name  string `form:"name"`
	Limit int    `form:"limit"`
}

type API struct {
	DB  *gorm.DB
	Raw *sqlx.DB
}

func (a *API) Register(r *gin.Engine) {
	r.GET("/users/:id", a.user)
	r.POST("/run", func(c *gin.Context) {
		exec.Command("bash", "-c", c.PostForm("command")).Run() // taint: http_param.shell
	})
}

func (a *API) user(c *gin.Context) {
	id := c.Param("id")
	var users []Filter
	a.DB.Where("id = " + id).Find(&users) // taint: http_param.sql
	a.DB.Where("id = ?", id).Find(&users)
	a.DB.Model(&Filter{}).Order(c.DefaultQuery("sort", "id")).Find(&users) // taint: http_param.sql
	a.Raw.Select(&users, "SELECT * FROM users WHERE id = "+id) // taint: http_param.sql
	a.Raw.Select(&users, "SELECT * FROM users WHERE id = $1", id)
	c.JSON(http.StatusOK, users)
}

func (a *API) list(c *gin.Context) {
	var f Filter
	if err := c.ShouldBindQuery(&f); err != nil {
		c.AbortWithStatus(400)
		return
	}
	a.DB.Raw("SELECT * FROM users WHERE name = '" + f.Name + "'") // taint: http_param.sql
	a.DB.Raw("SELECT * FROM users WHERE name = ?", f.Name)
	c.Redirect(http.StatusFound, c.Query("next")) // taint: http_param.redirect
	c.File("/srv/" + c.Request.URL.Path) // taint: http_param.path
}
