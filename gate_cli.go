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
	address string
	config  string
	adapter string
	timeout time.Duration
}

func configureGateCommand(root *cobra.Command) {
	var options gateCLIOptions
	flags := root.PersistentFlags()
	flags.StringVar(&options.address, "address", "", "Caddy Admin API endpoint")
	flags.StringVar(&options.config, "config", "", "Read an admin endpoint hint from this Caddy config")
	flags.StringVar(&options.adapter, "adapter", "", "Adapter for the discovery config")
	flags.DurationVar(&options.timeout, "timeout", 10*time.Second, "Admin API request timeout")
	root.SilenceUsage = true

	endpoint := &cobra.Command{Use: "endpoint", Short: "Inspect Admin API endpoint selection"}
	var jsonOutput bool
	show := &cobra.Command{
		Use:   "show",
		Short: "Show the endpoint and its source without connecting",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if options.timeout <= 0 {
				return errors.New("--timeout must be positive")
			}
			selected, err := resolveGateEndpoint(options, cmd.Flags().Changed("address"), os.LookupEnv)
			if err != nil {
				return err
			}
			if jsonOutput {
				return json.NewEncoder(cmd.OutOrStdout()).Encode(selected)
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "%s (%s)\n", selected.Address, selected.Source)
			return err
		},
	}
	show.Flags().BoolVar(&jsonOutput, "json", false, "Print JSON")
	endpoint.AddCommand(show)
	root.AddCommand(endpoint)
}
