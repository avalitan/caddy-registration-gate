package registrationgate

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"time"

	caddycmd "github.com/caddyserver/caddy/v2/cmd"
	"github.com/spf13/cobra"
)

func init() {
	caddycmd.RegisterCommand(caddycmd.Command{
		Name:      "gate",
		Short:     "Inspect and administer Registration Gate",
		CobraFunc: configureGateCommand,
	})
}

type gateCLIOptions struct {
	address       string
	config        string
	adapter       string
	timeout       time.Duration
	output        string
	json          bool
	initiator     string
	correlationID string
}

func configureGateCommand(root *cobra.Command) {
	var options gateCLIOptions
	flags := root.PersistentFlags()
	flags.StringVar(&options.address, "address", "", "Caddy Admin API endpoint")
	flags.StringVar(&options.config, "config", "", "Read an admin endpoint hint from this Caddy config")
	flags.StringVar(&options.adapter, "adapter", "", "Adapter for the discovery config")
	flags.DurationVar(&options.timeout, "timeout", 10*time.Second, "Admin API request timeout")
	flags.StringVar(&options.output, "output", "table", "Output format (table or json)")
	flags.BoolVar(&options.json, "json", false, "Print the native JSON response")
	flags.StringVar(&options.initiator, "initiator", "", "Unverified audit label")
	flags.StringVar(&options.correlationID, "request-id", "", "Caller-supplied correlation ID")
	root.SilenceUsage = true
	root.Long = "Inspect Registration Gate through Caddy's native Admin API. Inspection commands are read-only. Endpoint discovery works offline."
	for _, name := range []string{"address", "initiator", "request-id", "adapter", "timeout"} {
		_ = root.RegisterFlagCompletionFunc(name, cobra.NoFileCompletions)
	}
	gateChoices(root, "output", "table", "json")
	root.SetFlagErrorFunc(func(cmd *cobra.Command, err error) error {
		return gateCLIExit(cmd, 2, err)
	})
	endpoint := &cobra.Command{Use: "endpoint", Short: "Inspect Admin API endpoint selection"}
	show := &cobra.Command{
		Use:               "show",
		Short:             "Show the endpoint and its source without connecting",
		ValidArgsFunction: cobra.NoFileCompletions,
		RunE: func(cmd *cobra.Command, args []string) error {
			if err := cobra.NoArgs(cmd, args); err != nil {
				return gateCLIExit(cmd, 2, err)
			}
			jsonOutput, err := options.jsonOutput(cmd)
			if err != nil {
				return gateCLIExit(cmd, 2, err)
			}
			selected, err := options.endpoint(cmd)
			if err != nil {
				return gateCLIExit(cmd, 2, err)
			}
			if jsonOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(selected)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s (%s)\n", selected.Address, selected.Source)
			return err
		},
	}
	endpoint.AddCommand(show)
	root.AddCommand(endpoint)
	registerGateReads(root, &options)
}

func (options gateCLIOptions) jsonOutput(cmd *cobra.Command) (bool, error) {
	if options.output != "table" && options.output != "json" {
		return false, errors.New("--output must be table or json")
	}
	if options.json && cmd.Flags().Changed("output") && options.output == "table" {
		return false, errors.New("--json conflicts with --output table")
	}
	return options.json || options.output == "json", nil
}

func (options gateCLIOptions) endpoint(cmd *cobra.Command) (gateEndpoint, error) {
	if options.timeout <= 0 {
		return gateEndpoint{}, errors.New("--timeout must be positive")
	}
	return resolveGateEndpoint(options, cmd.Flags().Changed("address"), os.LookupEnv)
}

func gateCLIExit(cmd *cobra.Command, code int, err error) error {
	if err == nil {
		return nil
	}
	return caddycmd.WrapCommandFuncForCobra(func(caddycmd.Flags) (int, error) {
		return code, err
	})(cmd, nil)
}

func gateChoices(cmd *cobra.Command, flag string, choices ...string) {
	_ = cmd.RegisterFlagCompletionFunc(flag, func(*cobra.Command, []string, string) ([]string, cobra.ShellCompDirective) {
		return choices, cobra.ShellCompDirectiveNoFileComp
	})
}
