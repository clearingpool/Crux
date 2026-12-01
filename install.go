package main

import (
	_ "embed"
	"fmt"
	"os"
	"os/exec"
)

//go:embed templates/config.json
var defaultConfig []byte

//go:embed templates/crux.service
var serviceFile []byte

//go:embed templates/49-crux.rules
var polkitRule []byte

func RunInstall() {
	fmt.Printf("%s Crux installation starts...\n", Evnt)
	if os.Geteuid() != 0 {
		fmt.Printf("%s Installation must be at root\n", Ftl)
		os.Exit(1)
	}

	execPath, err := os.Executable()
	if err != nil {
		fmt.Printf("%s Crux path error: %v\n", Ftl, err)
		os.Exit(1)
	}

	destPath := "/usr/local/bin/crux"

	data, err := os.ReadFile(execPath)
	if err != nil {
		fmt.Printf("%s Crux file error: %v\n", Ftl, err)
		os.Exit(1)
	}
	if err := os.WriteFile(destPath, data, 0755); err != nil {
		fmt.Printf("%s Write error: %v\n", Ftl, err)
		os.Exit(1)
	}
	fmt.Printf("%s Successfully installed: %v \n", Evnt, destPath)

	os.MkdirAll("/etc/crux", 0755)
	os.MkdirAll("/etc/polkit-1/rules.d", 0755)

	if _, err := os.Stat("/etc/crux/config.json"); os.IsNotExist(err) {
		os.WriteFile("/etc/crux/config.json", defaultConfig, 0644)
		fmt.Printf("%s Config was created: /etc/crux/config.json\n", Ftl)
	}
	os.WriteFile("/etc/systemd/system/crux.service", serviceFile, 0644)
	fmt.Printf("%s Systemd unit was created: /etc/systemd/system/crux.service\n", Evnt)

	os.WriteFile("/etc/polkit-1/rules.d/49-crux.rules", polkitRule, 0644)
	fmt.Printf("%s Polkit rule was created: /etc/polkit-1/rules.d/49-crux.rules\n", Evnt)

	fmt.Printf("%s Systemd reload...\n", Evnt)
	exec.Command("systemctl", "daemon-reload").Run()
	if err := exec.Command("systemctl", "enable", "--now", "crux").Run(); err != nil {
		fmt.Printf("%s Service start error: %v\n", Ftl, err)
	}

	fmt.Printf("%s Installation successfully over\n", Evnt)
}

func Reload() {
	err := os.Remove("/etc/crux/config.json")
	if err != nil {
		fmt.Println("Config doesn't exist")
	}
	os.WriteFile("/etc/crux/config.json", defaultConfig, 0644)
	fmt.Printf("%s Config was successfully loaded", Evnt)
	err = os.Remove("/etc/polkit-1/rules.d/49-crux.rules")
	if err != nil {
		fmt.Println("Polkit rule doesn't exist")
	}

}
