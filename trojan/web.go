package trojan

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"os"
	"strconv"
	"trojan/core"
	"trojan/util"
)

// WebMenu web管理菜单
func WebMenu() {
	fmt.Println()
	menu := []string{"重置web管理员密码", "修改显示的域名(非申请证书)"}
	switch util.LoopInput("请选择: ", menu, true) {
	case 1:
		ResetAdminPass()
	case 2:
		if err := SetDomain(""); err != nil {
			fmt.Println(err)
		}
	}
}

// ResetAdminPass 重置管理员密码
func ResetAdminPass() {
	inputPass := util.Input("请输入admin用户密码: ", "")
	if inputPass == "" {
		fmt.Println("撤销更改!")
	} else {
		encryPass := sha256.Sum224([]byte(inputPass))
		err := core.SetValue("admin_pass", fmt.Sprintf("%x", encryPass))
		if err == nil {
			fmt.Println(util.Green("重置admin密码成功!"))
		} else {
			fmt.Println(err)
		}
	}
}

// SetDomain 设置显示的域名
func SetDomain(domain string) error {
	if domain == "" {
		domain = util.Input("请输入要显示的域名地址: ", "")
	}
	if domain == "" {
		fmt.Println("撤销更改!")
	} else {
		if !core.WriteDomain(domain) {
			return errors.New("write Trojan domain failed")
		}
		if err := Restart(); err != nil {
			return err
		}
		fmt.Println("修改domain成功!")
	}
	return nil
}

// GetDomainAndPort 获取域名和端口
func GetDomainAndPort() (string, int, error) {
	config, err := core.GetConfig()
	if err != nil {
		return "", 0, err
	}
	port := config.LocalPort
	if value, ok := os.LookupEnv("TROJAN_PUBLIC_PORT"); ok {
		port, err = strconv.Atoi(value)
		if err != nil || port < 1 || port > 65535 {
			return "", 0, errors.New("TROJAN_PUBLIC_PORT must be an integer from 1 to 65535")
		}
	}
	if config.SSl.Sni == "" || port < 1 || port > 65535 {
		return "", 0, errors.New("invalid Trojan share endpoint configuration")
	}
	return config.SSl.Sni, port, nil
}
