package registrationgate

import (
	"errors"
	"fmt"
	"net/url"
	"strconv"
	"strings"

	"github.com/spf13/cobra"
)

type gateReadSpec struct {
	use, short, path, fields string
	args                     []func(string) bool
	list                     bool
	filter                   string
}

func registerGateReads(root *cobra.Command, options *gateCLIOptions) {
	const operationFields = "id state action service revision affected_services created_at request_id"
	const revisionFields = "revision operation_id state desired_digest prior_digest snapshot_present parent_revision generator_version schema_version generated_at created_at"
	const serviceFields = "name type mode owner_principal_id revision etag apply_state listener hostname transport template empty_policy expires_at deleting management_denied routing_disabled principal_suspended contributions_paused conflicts"
	const serviceListFields = "name type mode apply_state listener revision"
	const backendListFields = "service instance status owner_principal_id revision expires_at"
	const backendFields = "service instance owner_principal_id status revision etag apply_state address_source expires_at management_denied"
	const principalFields = "id status credential_count service_count backend_count created_at disabled_at"
	const policyFields = "name scope provenance revision etag"
	name := configName.MatchString
	revision := func(s string) bool { _, ok := nativeID(s); return ok }
	operation := func(s string) bool {
		id, ok := strings.CutPrefix(s, "op_")
		return ok && revision(id)
	}

	register := func(parent *cobra.Command, specs ...gateReadSpec) {
		for _, spec := range specs {
			parent.AddCommand(newGateRead(spec, options))
		}
	}
	group := func(use, short string, specs ...gateReadSpec) {
		parent := &cobra.Command{Use: use, Short: short}
		register(parent, specs...)
		root.AddCommand(parent)
	}
	register(root,
		gateReadSpec{use: "status", short: "Show gate status and reconciliation", path: "/status",
			fields: "state ready reasons module_version api_version generator_version sqlite journal_mode cleanup.enabled cleanup.state cleanup.interval cleanup.expired_visible desired.revision applied.revision revision_mismatch observed.state last_reconciliation.outcome"},
		gateReadSpec{use: "health", short: "Check gate readiness", path: "/health", fields: "state ready reasons"},
	)
	group("operations", "Inspect operation journal entries",
		gateReadSpec{use: "list", short: "List operations", path: "/operations", fields: "id state action service revision created_at", list: true},
		gateReadSpec{use: "show <operation-id>", short: "Show an operation", path: "/operations/%s", fields: operationFields, args: []func(string) bool{operation}},
	)
	group("revisions", "Inspect configuration revisions",
		gateReadSpec{use: "list", short: "List revisions", path: "/revisions", fields: "revision operation_id state snapshot_present created_at", list: true},
		gateReadSpec{use: "show <revision>", short: "Show a revision", path: "/revisions/%s", fields: revisionFields, args: []func(string) bool{revision}},
	)
	group("audit", "Inspect the persisted audit journal",
		gateReadSpec{use: "list", short: "List audit records", path: "/audit", fields: "id timestamp action target result authenticated_as request_id revision", list: true},
	)
	group("config", "Inspect managed Caddy configuration",
		gateReadSpec{use: "diff", short: "Compare desired and active managed configuration", path: "/config/diff",
			fields: "state desired_revision desired_digest observed.state observed.digest added removed changed unrecognized_active_http_routes truncated"},
	)
	group("services", "Inspect managed services",
		gateReadSpec{use: "list", short: "List services", path: "/services", fields: serviceListFields, list: true, filter: "type"},
		gateReadSpec{use: "show <service>", short: "Show a service", path: "/services/%s", fields: serviceFields + " backend_count disabled_backend_count nomination", args: []func(string) bool{name}},
	)
	group("backends", "Inspect service backends",
		gateReadSpec{use: "list <service>", short: "List a service's backends", path: "/services/%s/backends", fields: backendListFields, args: []func(string) bool{name}, list: true},
		gateReadSpec{use: "show <service> <instance>", short: "Show a backend", path: "/services/%s/backends/%s", fields: backendFields, args: []func(string) bool{name, name}},
	)
	group("principals", "Inspect principals and their resources",
		gateReadSpec{use: "list", short: "List principals", path: "/principals", fields: principalFields, list: true},
		gateReadSpec{use: "show <principal-id>", short: "Show a principal", path: "/principals/%s", fields: principalFields, args: []func(string) bool{name}},
		gateReadSpec{use: "services <principal-id>", short: "List services owned by a principal", path: "/principals/%s/services", fields: serviceListFields, args: []func(string) bool{name}, list: true},
		gateReadSpec{use: "backends <principal-id>", short: "List backends owned by a principal", path: "/principals/%s/backends", fields: backendListFields, args: []func(string) bool{name}, list: true},
	)
	group("credentials", "Inspect public credential metadata",
		gateReadSpec{use: "list <principal-id>", short: "List a principal's credentials", path: "/principals/%s/credentials",
			fields: "id trust_domain spki_sha256 status trust_domain_enabled authorized_certificate_count enrolled_at retired_at", args: []func(string) bool{name}, list: true},
	)
	group("revocations", "Inspect revocations",
		gateReadSpec{use: "list", short: "List revocations", path: "/revocations", fields: "id scope target backend trust_domain action apply_state revision reason created_at", list: true},
	)
	group("takeovers", "Inspect takeover requests",
		gateReadSpec{use: "list", short: "List takeover requests", path: "/takeovers",
			fields: "id service requester_principal_id expected_owner_principal_id service_revision status decision result_revision expires_at nominated nomination_delay_met requester_active", list: true},
	)
	group("delegations", "Inspect service delegations",
		gateReadSpec{use: "list <service>", short: "List a service's delegations", path: "/services/%s/delegations",
			fields: "id issuer_principal_id grantee_principal_id capabilities status expires_at", args: []func(string) bool{name}, list: true},
	)
	group("leases", "Inspect registration leases",
		gateReadSpec{use: "list", short: "List leases", path: "/leases",
			fields: "id service backend renewer_principal_id policy expires_at last_heartbeat_at expired", list: true, filter: "expired"},
	)
	group("listeners", "Inspect named listeners and reservations",
		gateReadSpec{use: "list", short: "List listeners", path: "/listeners",
			fields: "name bind protocols trust_domains owner_principal_id dynamic revision etag provenance observation conflicts", list: true},
	)
	group("policies", "Inspect effective policy",
		gateReadSpec{use: "list", short: "List effective policies", path: "/policies", fields: "name scope provenance", list: true},
		gateReadSpec{use: "show <policy>", short: "Show an effective policy", path: "/policies/%s", fields: policyFields + " settings", args: []func(string) bool{name}},
	)
}

func newGateRead(spec gateReadSpec, options *gateCLIOptions) *cobra.Command {
	var limit int
	var cursor, serviceType string
	var expired bool
	cmd := &cobra.Command{
		Use:               spec.use,
		Short:             spec.short,
		ValidArgsFunction: cobra.NoFileCompletions,
	}
	flags := cmd.Flags()
	if spec.list {
		flags.IntVar(&limit, "limit", defaultNativePageSize, "Maximum records in this page (1–100)")
		flags.StringVar(&cursor, "cursor", "", "Resume a page with the returned cursor")
		_ = cmd.RegisterFlagCompletionFunc("cursor", cobra.NoFileCompletions)
	}
	switch spec.filter {
	case "type":
		flags.StringVar(&serviceType, "type", "", "Show only HTTP or TCP services")
		gateChoices(cmd, "type", "http", "tcp")
	case "expired":
		flags.BoolVar(&expired, "expired", false, "Show only expired leases")
	}
	cmd.RunE = func(cmd *cobra.Command, args []string) error {
		locallyInvalid := func(err error) error { return gateCLIExit(cmd, 2, err) }
		if err := cobra.ExactArgs(len(spec.args))(cmd, args); err != nil {
			return locallyInvalid(err)
		}
		values := make([]any, len(args))
		for index, arg := range args {
			if !spec.args[index](arg) {
				return locallyInvalid(fmt.Errorf("invalid resource argument %d", index+1))
			}
			values[index] = arg
		}
		query := make(url.Values)
		if cmd.Flags().Changed("limit") {
			if limit < 1 || limit > maxNativePageSize {
				return locallyInvalid(errors.New("--limit must be from 1 to 100"))
			}
			query.Set("limit", strconv.Itoa(limit))
		}
		if cmd.Flags().Changed("cursor") {
			if cursor == "" || len(cursor) > maxNativeCursorBytes {
				return locallyInvalid(errors.New("invalid --cursor"))
			}
			query.Set("cursor", cursor)
		}
		if cmd.Flags().Changed("type") {
			if serviceType != "http" && serviceType != "tcp" {
				return locallyInvalid(errors.New("--type must be http or tcp"))
			}
			query.Set("type", serviceType)
		}
		if expired {
			query.Set("expired", "true")
		}
		jsonOutput, err := options.jsonOutput(cmd)
		if err != nil {
			return locallyInvalid(err)
		}
		selected, err := options.endpoint(cmd)
		if err != nil {
			return locallyInvalid(err)
		}
		client := newGateClient(selected, options.timeout)
		defer client.http.CloseIdleConnections()
		if cmd.Flags().Changed("initiator") {
			label, problem := nativeAuditText(options.initiator, 128, "initiator")
			if problem != nil {
				return locallyInvalid(errors.New("invalid --initiator"))
			}
			client.initiator = label
		}
		if cmd.Flags().Changed("request-id") {
			if !configName.MatchString(options.correlationID) {
				return locallyInvalid(errors.New("invalid --request-id"))
			}
			client.correlationID = options.correlationID
		}

		result, err := client.get(cmd.Context(), fmt.Sprintf(spec.path, values...), query)
		if printErr := printGateRead(cmd.OutOrStdout(), spec, result, jsonOutput); printErr != nil {
			return gateCLIExit(cmd, 1, printErr)
		}
		var apiError *gateHTTPError
		switch {
		case errors.As(err, &apiError):
			if apiError.RequestID != "" {
				err = fmt.Errorf("%w (request %s)", err, apiError.RequestID)
			}
			return gateCLIExit(cmd, 4, err)
		case err != nil:
			return gateCLIExit(cmd, 3, err)
		default:
			return nil
		}
	}
	return cmd
}
