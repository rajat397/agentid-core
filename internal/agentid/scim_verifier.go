package agentid

import (
	"errors"
	"strings"
)

const (
	SCIMUserSchema    = "urn:ietf:params:scim:schemas:core:2.0:User"
	SCIMGroupSchema   = "urn:ietf:params:scim:schemas:core:2.0:Group"
	SCIMPatchOpSchema = "urn:ietf:params:scim:api:messages:2.0:PatchOp"
)

type SCIMUser struct {
	UserName   string
	ExternalID string
	ID         string
	Active     *bool
}

type SCIMLifecycleIntent struct {
	Operation  string
	Source     string
	SubjectRef string
}

func VerifySCIMUserResource(raw map[string]any) (SCIMUser, error) {
	schemas, err := scimSchemas(raw)
	if err != nil {
		return SCIMUser{}, err
	}
	if !scimHasSchema(schemas, SCIMUserSchema) {
		return SCIMUser{}, errors.New("user schema missing")
	}
	userName := stringField(raw, "userName")
	if userName == "" {
		return SCIMUser{}, errors.New("userName required")
	}
	user := SCIMUser{UserName: userName}
	if value, ok := raw["externalId"]; ok {
		user.ExternalID, ok = value.(string)
		if !ok || user.ExternalID == "" {
			return SCIMUser{}, errors.New("externalId must be non-empty")
		}
	}
	if value, ok := raw["id"]; ok {
		user.ID, ok = value.(string)
		if !ok || user.ID == "" {
			return SCIMUser{}, errors.New("id must be non-empty")
		}
	}
	if value, ok := raw["active"]; ok {
		active, ok := value.(bool)
		if !ok {
			return SCIMUser{}, errors.New("active must be boolean")
		}
		user.Active = &active
	}
	if value, ok := raw["meta"]; ok {
		meta := AsMap(value)
		if meta == nil {
			return SCIMUser{}, errors.New("invalid meta")
		}
		if resourceType, ok := meta["resourceType"]; ok {
			text, ok := resourceType.(string)
			if !ok || text != "User" {
				return SCIMUser{}, errors.New("invalid meta.resourceType")
			}
		}
	}
	return user, nil
}

func VerifySCIMUserDeactivation(raw map[string]any) (SCIMLifecycleIntent, error) {
	user, err := VerifySCIMUserResource(raw)
	if err != nil {
		return SCIMLifecycleIntent{}, err
	}
	if user.Active == nil || *user.Active {
		return SCIMLifecycleIntent{}, errors.New("user is not deactivated")
	}
	subject := user.ExternalID
	if subject == "" {
		subject = user.UserName
	}
	return SCIMLifecycleIntent{
		Operation:  "deactivate",
		Source:     "scim-user",
		SubjectRef: PseudonymousID(subject),
	}, nil
}

func VerifySCIMDeactivationPatch(raw map[string]any, resourceID string) (SCIMLifecycleIntent, error) {
	schemas, err := scimSchemas(raw)
	if err != nil {
		return SCIMLifecycleIntent{}, err
	}
	if !scimHasSchema(schemas, SCIMPatchOpSchema) {
		return SCIMLifecycleIntent{}, errors.New("patch schema missing")
	}
	if resourceID == "" {
		return SCIMLifecycleIntent{}, errors.New("resource id required")
	}
	value, ok := raw["Operations"]
	if !ok {
		return SCIMLifecycleIntent{}, errors.New("operations required")
	}
	operations, ok := value.([]any)
	if !ok || len(operations) == 0 {
		return SCIMLifecycleIntent{}, errors.New("operations required")
	}
	if len(operations) != 1 {
		return SCIMLifecycleIntent{}, errors.New("ambiguous operations")
	}
	operation := AsMap(operations[0])
	if operation == nil {
		return SCIMLifecycleIntent{}, errors.New("invalid operation")
	}
	op := stringField(operation, "op")
	if op != "add" && op != "replace" {
		return SCIMLifecycleIntent{}, errors.New("unsupported op")
	}
	path := stringField(operation, "path")
	if path == "" {
		return SCIMLifecycleIntent{}, errors.New("path required")
	}
	if !strings.EqualFold(path, "active") {
		return SCIMLifecycleIntent{}, errors.New("unsupported patch path")
	}
	active, ok := operation["value"].(bool)
	if !ok || active {
		return SCIMLifecycleIntent{}, errors.New("not a deactivation")
	}
	return SCIMLifecycleIntent{
		Operation:  "deactivate",
		Source:     "scim-patch",
		SubjectRef: PseudonymousID(resourceID),
	}, nil
}

func scimSchemas(raw map[string]any) ([]string, error) {
	value, ok := raw["schemas"]
	if !ok {
		return nil, errors.New("schemas required")
	}
	items, ok := value.([]any)
	if !ok {
		return nil, errors.New("schemas must be an array")
	}
	if len(items) == 0 {
		return nil, errors.New("schemas required")
	}
	schemas := make([]string, 0, len(items))
	seen := map[string]bool{}
	for _, item := range items {
		schema, ok := item.(string)
		if !ok || schema == "" {
			return nil, errors.New("schema must be a non-empty string")
		}
		if seen[schema] {
			return nil, errors.New("duplicate schema")
		}
		seen[schema] = true
		schemas = append(schemas, schema)
	}
	return schemas, nil
}

func scimHasSchema(schemas []string, wanted string) bool {
	for _, schema := range schemas {
		if schema == wanted {
			return true
		}
	}
	return false
}
