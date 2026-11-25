package cmd

import (
	"fmt"
	"os"
	"sort"
	"strings"
	"text/tabwriter"

	"github.com/spf13/cobra"

	"github.com/hakanyavuz/keyclohack/internal/kcwarden"
)

type reviewFlagValues struct {
	input  string
	output string
}

func newReviewCmd() *cobra.Command {
	flags := &reviewFlagValues{}
	cmd := &cobra.Command{
		Use:   "review [realm-export.json]",
		Short: "Print a role/group/service-account usage matrix from a realm export",
		Args:  cobra.MaximumNArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			if len(args) == 1 {
				flags.input = args[0]
			}
			if flags.input == "" {
				return fmt.Errorf("realm export file is required (use - for stdin)")
			}
			data, err := readAuditInput(flags.input)
			if err != nil {
				return err
			}
			export, err := kcwarden.LoadBytes(data)
			if err != nil {
				return err
			}
			return runReview(export, flags.output)
		},
	}
	cmd.Flags().StringVarP(&flags.output, "output", "o", "", "output file (default stdout)")
	return cmd
}

func runReview(export *kcwarden.Export, output string) error {
	var builder strings.Builder
	writer := tabwriter.NewWriter(&builder, 2, 4, 2, ' ', 0)
	fmt.Fprintln(writer, "ENTITY\tTYPE\tROLES / GROUPS")
	writeGroups(writer, export)
	writeServiceAccounts(writer, export)
	if err := writer.Flush(); err != nil {
		return err
	}
	if output == "" || output == "-" {
		_, err := os.Stdout.WriteString(builder.String())
		return err
	}
	return os.WriteFile(output, []byte(builder.String()), 0o600)
}

func writeGroups(w *tabwriter.Writer, export *kcwarden.Export) {
	var walk func(groups []map[string]any, parent string)
	walk = func(groups []map[string]any, parent string) {
		for _, group := range groups {
			name := kcwarden.Str(group, "name")
			path := kcwarden.Str(group, "path")
			if path == "" {
				path = parent + "/" + name
			}
			roles := append([]string{}, kcwarden.Strs(group, "realmRoles")...)
			for client, list := range kcwarden.Obj(group, "clientRoles") {
				if values, ok := list.([]any); ok {
					for _, value := range values {
						roles = append(roles, client+":"+fmt.Sprint(value))
					}
				}
			}
			sort.Strings(roles)
			fmt.Fprintf(w, "%s\tgroup\t%s\n", path, strings.Join(roles, ", "))
			walk(kcwarden.Objs(group, "subGroups"), path)
		}
	}
	walk(export.Groups, "")
}

func writeServiceAccounts(w *tabwriter.Writer, export *kcwarden.Export) {
	for _, user := range export.Users {
		client := kcwarden.Str(user, "serviceAccountClientId")
		username := kcwarden.Str(user, "username")
		if client == "" && !strings.HasPrefix(username, "service-account-") {
			continue
		}
		roles := append([]string{}, kcwarden.Strs(user, "realmRoles")...)
		for roleClient, list := range kcwarden.Obj(user, "clientRoles") {
			if values, ok := list.([]any); ok {
				for _, value := range values {
					roles = append(roles, roleClient+":"+fmt.Sprint(value))
				}
			}
		}
		sort.Strings(roles)
		groups := kcwarden.Strs(user, "groups")
		fmt.Fprintf(w, "%s\tservice-account\troles=[%s] groups=[%s] client=%s\n", username, strings.Join(roles, ", "), strings.Join(groups, ", "), client)
	}
}
