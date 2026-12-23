package sample

import (
	"golang.org/x/crypto/ssh"
)

func case0(config *ssh.ClientConfig) {
	// ruleid: go.crypto.ssh-host-key-ignored
	config.HostKeyCallback = ssh.InsecureIgnoreHostKey()
}

func case1(config *ssh.ClientConfig, key ssh.PublicKey) {
	// ok: go.crypto.ssh-host-key-ignored
	config.HostKeyCallback = ssh.FixedHostKey(key)
}
