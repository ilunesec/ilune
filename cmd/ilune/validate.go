package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/spf13/cobra"

	"github.com/ilunesec/ilune/internal/cli"
	"github.com/ilunesec/ilune/internal/scanconfig"
)

const validateExample = `  ilune validate
  ilune validate --config ci/ilune.yaml
  ilune validate --json
  ilune validate --schema > ilune.schema.json`

// newValidateCmd builds ilune validate, which checks the scanner configuration
// offline or prints its JSON Schema.
func newValidateCmd() *cobra.Command {
	var (
		config         string
		asJSON, schema bool
	)
	cmd := &cobra.Command{
		Use:   "validate",
		Short: "Check the scanner configuration without contacting anything",
		Long: "Check the scanner configuration (ilune.yaml) without contacting a source or the " +
			"control plane, and print each problem with its line and column. Exits 0 when the " +
			"file is valid, warnings included, and 3 when it is not. --schema prints the same " +
			"rules as a JSON Schema, for editors.",
		Example: validateExample,
		Args:    cli.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if schema {
				return cli.ExitWith(printSchema(cmd.OutOrStdout(), cmd.ErrOrStderr()))
			}
			return cli.ExitWith(validate(config, asJSON, cmd.InOrStdin(), cmd.OutOrStdout(),
				cmd.ErrOrStderr()))
		},
	}
	cmd.Flags().StringVarP(&config, "config", "c", "", "the scanner configuration, or - for "+
		"standard input (default $"+scanconfig.Variable+", else ~/.config/ilune/ilune.yaml)")
	cmd.Flags().BoolVar(&asJSON, "json", false, "write the result as JSON")
	cmd.Flags().BoolVar(&schema, "schema", false, "print the file's JSON Schema instead")
	cmd.MarkFlagsMutuallyExclusive("schema", "config")
	cmd.MarkFlagsMutuallyExclusive("schema", "json")
	return cmd
}

// validation is ilune validate's result, as --json writes it.
type validation struct {
	File     string               `json:"file"`
	Valid    bool                 `json:"valid"`
	Problems []scanconfig.Problem `json:"problems"`
}

// validate checks the file and prints the result, as text or JSON, and returns
// 0 when the file is valid and 3 when it is not or cannot be read.
func validate(flag string, asJSON bool, stdin io.Reader, stdout, stderr io.Writer) int {
	path, problems, err := checkConfig(flag, stdin)
	var invalid *scanconfig.InvalidError
	if err != nil && !errors.As(err, &invalid) {
		if !asJSON {
			cli.WriteString(stderr, "ilune validate: "+cli.EscapeError(err)+"\n")
			return cli.ExitUsage
		}
		// With --json, report a file that cannot be read in JSON too.
		problems = []scanconfig.Problem{{Severity: scanconfig.SeverityError, Message: err.Error()}}
	}
	result := validation{File: path, Valid: err == nil, Problems: problems}
	if result.Problems == nil {
		result.Problems = []scanconfig.Problem{}
	}
	if asJSON {
		encoder := json.NewEncoder(stdout)
		encoder.SetIndent("", "  ")
		encoder.SetEscapeHTML(false)
		if err := encoder.Encode(result); err != nil {
			cli.WriteString(stderr, fmt.Sprintf("ilune validate: write the result: %v\n", err))
			return cli.ExitFailed
		}
	} else {
		cli.WriteString(stdout, summary(result))
	}
	if !result.Valid {
		return cli.ExitUsage
	}
	return cli.ExitOK
}

// checkConfig checks the configuration file named by flag or the environment, or standard input if
// flag is "-". It returns an *scanconfig.InvalidError if the file was read but is not valid.
func checkConfig(flag string, stdin io.Reader) (string, []scanconfig.Problem, error) {
	opts := scanconfig.Options{Integrations: allIntegrations(), LookupEnv: os.LookupEnv}
	if flag == "-" {
		data, err := io.ReadAll(stdin)
		if err != nil {
			return "", nil, fmt.Errorf("read the scanner configuration from standard input: %w", err)
		}
		_, problems, err := scanconfig.Parse("<stdin>", data, opts)
		return "<stdin>", problems, err
	}
	path, err := scanconfig.Path(flag, os.Getenv)
	if err != nil {
		return "", nil, err
	}
	_, problems, err := scanconfig.Load(path, opts)
	if errors.Is(err, os.ErrNotExist) {
		return path, nil, fmt.Errorf("there is no scanner configuration at %s; create it, or "+
			"name it with --config or %s", path, scanconfig.Variable)
	}
	return path, problems, err
}

// summary lists each problem, escaped for a terminal, then the verdict.
func summary(result validation) string {
	var text string
	errorCount, warningCount := 0, 0
	for _, problem := range result.Problems {
		text += cli.EscapeControl(problem.At(result.File)) + "\n"
		if problem.Severity == scanconfig.SeverityError {
			errorCount++
		} else {
			warningCount++
		}
	}
	verdict := "is valid"
	if !result.Valid {
		verdict = "is not valid: " + count(errorCount, "error")
		if warningCount > 0 {
			verdict += ", " + count(warningCount, "warning")
		}
	} else if warningCount > 0 {
		verdict += ", with " + count(warningCount, "warning")
	}
	return text + cli.EscapeControl(result.File) + " " + verdict + ".\n"
}

func count(n int, noun string) string {
	if n == 1 {
		return "1 " + noun
	}
	return fmt.Sprintf("%d %ss", n, noun)
}

// printSchema writes the JSON Schema of the file. It comes from the rules and integrations that
// ilune validate uses in this binary.
func printSchema(stdout, stderr io.Writer) int {
	schema, err := scanconfig.Schema(allIntegrations())
	if err != nil {
		cli.WriteString(stderr, fmt.Sprintf("ilune validate: build the JSON Schema: %v\n", err))
		return cli.ExitFailed
	}
	cli.WriteString(stdout, string(schema)+"\n")
	return cli.ExitOK
}
