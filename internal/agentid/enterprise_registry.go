package agentid

import (
	"errors"
	"io"
	"sync"
)

type CommandHandler func(args []string, stdout, stderr io.Writer) int

var (
	enterpriseCommandsMu sync.RWMutex
	enterpriseCommands   = map[string]CommandHandler{}
)

func RegisterEnterpriseCommand(name string, handler CommandHandler) error {
	if name == "" {
		return errors.New("command name is required")
	}
	if handler == nil {
		return errors.New("command handler is required")
	}
	enterpriseCommandsMu.Lock()
	defer enterpriseCommandsMu.Unlock()
	if _, exists := enterpriseCommands[name]; exists {
		return errors.New("command already registered: " + name)
	}
	enterpriseCommands[name] = handler
	return nil
}

func EnterpriseCommand(name string) (CommandHandler, bool) {
	enterpriseCommandsMu.RLock()
	defer enterpriseCommandsMu.RUnlock()
	handler, ok := enterpriseCommands[name]
	return handler, ok
}

func clearEnterpriseCommands() {
	enterpriseCommandsMu.Lock()
	defer enterpriseCommandsMu.Unlock()
	enterpriseCommands = map[string]CommandHandler{}
}
