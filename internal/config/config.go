package config

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
)

var Cfg *Config

func LoadConfig(filePath string) error {
	file, err := os.Open(filePath)
	if err != nil {
		return fmt.Errorf("failed to open config file: %w", err)
	}
	defer file.Close()

	bytes, err := io.ReadAll(file)
	if err != nil {
		return fmt.Errorf("failed to read config file: %w", err)
	}

	err = json.Unmarshal(bytes, &Cfg)
	if err != nil {
		return fmt.Errorf("failed to unmarshal config JSON: %w", err)
	}
	return nil
}
