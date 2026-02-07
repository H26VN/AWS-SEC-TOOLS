package main

import (
	"fmt"
	"os"

	"iam-audit/internal/audit"

	"github.com/spf13/cobra"
)

var (
	inputDir   string
	outputFile string
)

func main() {
	var rootCmd = &cobra.Command{
		Use:   "iam-audit",
		Short: "Audit IAM policies for security risks",
		RunE: func(cmd *cobra.Command, args []string) error {
			if inputDir == "" || outputFile == "" {
				return fmt.Errorf("both input and output flags are required")
			}
			fmt.Printf("Auditing policies in %s -> %s\n", inputDir, outputFile)
			return audit.ProcessDirectory(inputDir, outputFile)
		},
	}

	rootCmd.Flags().StringVarP(&inputDir, "input", "i", "", "Input directory containing IAM policies")
	rootCmd.Flags().StringVarP(&outputFile, "output", "o", "", "Output JSON file for findings")
	rootCmd.MarkFlagRequired("input")
	rootCmd.MarkFlagRequired("output")

	if err := rootCmd.Execute(); err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
