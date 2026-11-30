package agentid

import (
	"errors"
)

type NGACNode struct {
	Type string
}

type NGACEdge struct {
	From string
	To   string
}

type NGACAssociation struct {
	UserAttribute   string
	Rights          []string
	TargetAttribute string
}

type NGACProhibition struct {
	User            string
	UserAttribute   string
	Rights          []string
	TargetAttribute string
}

type NGACGraph struct {
	Nodes        map[string]NGACNode
	Assignments  []NGACEdge
	Associations []NGACAssociation
	Prohibitions []NGACProhibition
}

type NGACRequest struct {
	User   string
	Right  string
	Object string
}

func VerifyNGACPolicyGraph(raw map[string]any) (NGACGraph, error) {
	if raw == nil {
		return NGACGraph{}, errors.New("graph required")
	}
	rawNodes, ok := raw["nodes"].(map[string]any)
	if !ok || len(rawNodes) == 0 {
		return NGACGraph{}, errors.New("nodes required")
	}
	graph := NGACGraph{Nodes: map[string]NGACNode{}}
	policyClasses := 0
	policyClassID := ""
	for id, value := range rawNodes {
		nodeType, ok := value.(string)
		if !ok {
			return NGACGraph{}, errors.New("invalid node type")
		}
		switch nodeType {
		case "user", "user_attribute", "object_attribute", "object", "policy_class":
		default:
			return NGACGraph{}, errors.New("invalid node type")
		}
		if nodeType == "policy_class" {
			policyClasses++
			policyClassID = id
		}
		graph.Nodes[id] = NGACNode{Type: nodeType}
	}
	if policyClasses != 1 {
		return NGACGraph{}, errors.New("exactly one policy class required")
	}

	assignments, err := ngacEdges(raw["assignments"])
	if err != nil {
		return NGACGraph{}, err
	}
	for _, edge := range assignments {
		fromNode, ok := graph.Nodes[edge.From]
		if !ok {
			return NGACGraph{}, errors.New("unknown node in assignment")
		}
		toNode, ok := graph.Nodes[edge.To]
		if !ok {
			return NGACGraph{}, errors.New("unknown node in assignment")
		}
		if !ngacValidAssignment(fromNode.Type, toNode.Type) {
			return NGACGraph{}, errors.New("invalid assignment types")
		}
	}
	if ngacHasCycle(graph.Nodes, assignments) {
		return NGACGraph{}, errors.New("assignment cycle")
	}
	for id := range graph.Nodes {
		if graph.Nodes[id].Type == "policy_class" {
			continue
		}
		if !ngacReach(assignments, id, false)[policyClassID] {
			return NGACGraph{}, errors.New("no path to policy class")
		}
	}
	graph.Assignments = assignments

	rawAssociations, ok := raw["associations"].([]any)
	if !ok || len(rawAssociations) == 0 {
		return NGACGraph{}, errors.New("associations required")
	}
	for _, item := range rawAssociations {
		associationMap := AsMap(item)
		if associationMap == nil {
			return NGACGraph{}, errors.New("invalid association")
		}
		userAttribute := stringField(associationMap, "user_attribute")
		targetAttribute := stringField(associationMap, "target_attribute")
		userNode, ok := graph.Nodes[userAttribute]
		if !ok || userNode.Type != "user_attribute" {
			return NGACGraph{}, errors.New("unknown node in association")
		}
		targetNode, ok := graph.Nodes[targetAttribute]
		if !ok || !ngacAttributeType(targetNode.Type) {
			return NGACGraph{}, errors.New("unknown node in association")
		}
		rights, err := ngacRights(associationMap["rights"])
		if err != nil {
			return NGACGraph{}, err
		}
		graph.Associations = append(graph.Associations, NGACAssociation{
			UserAttribute: userAttribute, Rights: rights, TargetAttribute: targetAttribute,
		})
	}

	if rawProhibitions, ok := raw["prohibitions"]; ok {
		items, ok := rawProhibitions.([]any)
		if !ok {
			return NGACGraph{}, errors.New("prohibitions must be an array")
		}
		for _, item := range items {
			prohibitionMap := AsMap(item)
			if prohibitionMap == nil {
				return NGACGraph{}, errors.New("invalid prohibition")
			}
			user := stringField(prohibitionMap, "user")
			userAttribute := stringField(prohibitionMap, "user_attribute")
			if (user == "") == (userAttribute == "") {
				return NGACGraph{}, errors.New("prohibition needs user or user_attribute")
			}
			if user != "" {
				userNode, ok := graph.Nodes[user]
				if !ok || userNode.Type != "user" {
					return NGACGraph{}, errors.New("unknown node in prohibition")
				}
			}
			if userAttribute != "" {
				userNode, ok := graph.Nodes[userAttribute]
				if !ok || userNode.Type != "user_attribute" {
					return NGACGraph{}, errors.New("unknown node in prohibition")
				}
			}
			targetAttribute := stringField(prohibitionMap, "target_attribute")
			targetNode, ok := graph.Nodes[targetAttribute]
			if !ok || !ngacAttributeType(targetNode.Type) {
				return NGACGraph{}, errors.New("unknown node in prohibition")
			}
			rights, err := ngacRights(prohibitionMap["rights"])
			if err != nil {
				return NGACGraph{}, err
			}
			graph.Prohibitions = append(graph.Prohibitions, NGACProhibition{
				User: user, UserAttribute: userAttribute, Rights: rights, TargetAttribute: targetAttribute,
			})
		}
	}
	return graph, nil
}

func EvaluateNGACRequest(graph NGACGraph, request NGACRequest) (Decision, error) {
	if request.User == "" || request.Right == "" || request.Object == "" {
		return Decision{}, errors.New("request needs user, right and object")
	}
	userNode, ok := graph.Nodes[request.User]
	if !ok || userNode.Type != "user" {
		return Decision{}, errors.New("unknown user")
	}
	objectNode, ok := graph.Nodes[request.Object]
	if !ok || objectNode.Type != "object" {
		return Decision{}, errors.New("unknown object")
	}
	userReach := ngacReach(graph.Assignments, request.User, false)
	objectReach := ngacReach(graph.Assignments, request.Object, true)

	for _, prohibition := range graph.Prohibitions {
		subjectMatch := prohibition.User == request.User ||
			prohibition.UserAttribute != "" && userReach[prohibition.UserAttribute]
		if subjectMatch && objectReach[prohibition.TargetAttribute] && ngacHasRight(prohibition.Rights, request.Right) {
			return Decision{Outcome: "invalid", Reason: "prohibition denies " + request.Right}, nil
		}
	}
	for _, association := range graph.Associations {
		if userReach[association.UserAttribute] &&
			objectReach[association.TargetAttribute] &&
			ngacHasRight(association.Rights, request.Right) {
			return Decision{
				Outcome:   "valid",
				Reason:    "NGAC privilege via " + association.UserAttribute,
				Evaluated: []any{map[string]any{"association": association.UserAttribute, "right": request.Right}},
			}, nil
		}
	}
	return Decision{Outcome: "invalid", Reason: "implicit deny: no NGAC privilege"}, nil
}

func ngacEdges(value any) ([]NGACEdge, error) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("assignments required")
	}
	edges := make([]NGACEdge, 0, len(items))
	for _, item := range items {
		m := AsMap(item)
		from := stringField(m, "from")
		to := stringField(m, "to")
		if m == nil || from == "" || to == "" {
			return nil, errors.New("invalid assignment")
		}
		edges = append(edges, NGACEdge{From: from, To: to})
	}
	return edges, nil
}

func ngacRights(value any) ([]string, error) {
	items, ok := value.([]any)
	if !ok || len(items) == 0 {
		return nil, errors.New("rights must be non-empty")
	}
	rights := make([]string, 0, len(items))
	for _, item := range items {
		right, ok := item.(string)
		if !ok || right == "" {
			return nil, errors.New("rights must be non-empty")
		}
		rights = append(rights, right)
	}
	return rights, nil
}

func ngacValidAssignment(fromType, toType string) bool {
	switch fromType {
	case "user":
		return toType == "user_attribute"
	case "user_attribute":
		return toType == "user_attribute" || toType == "policy_class"
	case "object":
		return toType == "object_attribute"
	case "object_attribute":
		return toType == "object_attribute" || toType == "policy_class"
	default:
		return false
	}
}

func ngacAttributeType(nodeType string) bool {
	return nodeType == "user_attribute" || nodeType == "object_attribute"
}

func ngacHasRight(rights []string, wanted string) bool {
	for _, right := range rights {
		if right == wanted {
			return true
		}
	}
	return false
}

func ngacReach(edges []NGACEdge, start string, includeStart bool) map[string]bool {
	adjacency := map[string][]string{}
	for _, edge := range edges {
		adjacency[edge.From] = append(adjacency[edge.From], edge.To)
	}
	seen := map[string]bool{start: includeStart}
	queue := []string{start}
	for len(queue) > 0 {
		current := queue[0]
		queue = queue[1:]
		for _, next := range adjacency[current] {
			if !seen[next] {
				seen[next] = true
				queue = append(queue, next)
			}
		}
	}
	return seen
}

func ngacHasCycle(nodes map[string]NGACNode, edges []NGACEdge) bool {
	adjacency := map[string][]string{}
	for id := range nodes {
		adjacency[id] = nil
	}
	for _, edge := range edges {
		adjacency[edge.From] = append(adjacency[edge.From], edge.To)
	}
	state := map[string]int{}
	var visit func(string) bool
	visit = func(id string) bool {
		if state[id] == 1 {
			return true
		}
		if state[id] == 2 {
			return false
		}
		state[id] = 1
		for _, next := range adjacency[id] {
			if visit(next) {
				return true
			}
		}
		state[id] = 2
		return false
	}
	for id := range nodes {
		if visit(id) {
			return true
		}
	}
	return false
}
