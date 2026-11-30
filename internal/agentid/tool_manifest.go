package agentid

func ToolSchemaDigest(mapping ToolMapping) string {
	if mapping.ToolSchemaDigest != "" {
		return mapping.ToolSchemaDigest
	}
	if mapping.ToolSchema == nil {
		return ""
	}
	data, err := CanonicalJSON(mapping.ToolSchema)
	if err != nil {
		return ""
	}
	return DigestSHA256(data)
}

func ToolManifestDigest(mapping ToolMapping) string {
	data, err := CanonicalJSON(mapping)
	if err != nil {
		return ""
	}
	return DigestSHA256(data)
}
