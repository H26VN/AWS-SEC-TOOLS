package main

import (
	"fmt"
	"os"

	"trail-normalize/internal/normalize"

	"github.com/spf13/cobra"
)

var (
	inputPath  string
	outputPath string
)

func main() {
	var rootCmd = &cobra.Command{
		Use:   "trail-normalize",
		Short: "Normalize CloudTrail logs to JSONL",
		Long:  `Reads CloudTrail JSON logs (single file or directory) and outputs a normalized JSONL file.`,
		RunE: func(cmd *cobra.Command, args []string) error {
			if inputPath == "" || outputPath == "" {
				return fmt.Errorf("both input and output flags are required")
			}
			fmt.Printf("Normalizing events from %s to %s\n", inputPath, outputPath)
			return normalize.ProcessInput(inputPath, outputPath)
		},
	}

	rootCmd.Flags().StringVarP(&inputPath, "input", "i", "", "Input CloudTrail JSON file or directory containing .json files")
	rootCmd.Flags().StringVarP(&outputPath, "output", "o", "", "Output normalized JSONL file path")
	
	if err := rootCmd.MarkFlagRequired("input"); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
	if err := rootCmd.MarkFlagRequired("output"); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
