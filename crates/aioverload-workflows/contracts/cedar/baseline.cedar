// workflows.approvals.decide
@id("workflows.approvals.decide")
permit(principal,
    action == AiOverload::Action::"workflows.approvals.decide",
    resource is AiOverload::Approval)
when { resource.owner.contains(principal.id) };

// workflows.definitions.list
@id("workflows.definitions.list")
permit(principal,
    action == AiOverload::Action::"workflows.definitions.list",
    resource is AiOverload::WorkflowDefinition)
when { principal.roles.contains("org-admin") };

// workflows.definitions.publish
@id("workflows.definitions.publish")
permit(principal,
    action == AiOverload::Action::"workflows.definitions.publish",
    resource is AiOverload::WorkflowDefinition)
when { principal.roles.contains("org-admin") };

// workflows.definitions.read
@id("workflows.definitions.read")
permit(principal,
    action == AiOverload::Action::"workflows.definitions.read",
    resource is AiOverload::WorkflowDefinition)
when { principal.roles.contains("org-admin") };

// workflows.executions.cancel
@id("workflows.executions.cancel")
permit(principal,
    action == AiOverload::Action::"workflows.executions.cancel",
    resource is AiOverload::WorkflowExecution)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workflows.executions.get
@id("workflows.executions.get")
permit(principal,
    action == AiOverload::Action::"workflows.executions.get",
    resource is AiOverload::WorkflowExecution)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// workflows.executions.list
@id("workflows.executions.list")
permit(principal,
    action == AiOverload::Action::"workflows.executions.list",
    resource is AiOverload::WorkflowExecution)
when { principal.roles.contains("org-admin") };

// workflows.executions.signal
@id("workflows.executions.signal")
permit(principal,
    action == AiOverload::Action::"workflows.executions.signal",
    resource is AiOverload::WorkflowExecution)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workflows.executions.start
@id("workflows.executions.start")
permit(principal,
    action == AiOverload::Action::"workflows.executions.start",
    resource is AiOverload::WorkflowExecution);
