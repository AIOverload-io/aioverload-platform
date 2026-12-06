// workflows.action.invoke
@id("workflows.action.invoke")
permit(principal,
    action == AiOverload::Action::"workflows.action.invoke",
    resource is AiOverload::WorkItemEffect);

// workitems.items.assign
@id("workitems.items.assign")
permit(principal,
    action == AiOverload::Action::"workitems.items.assign",
    resource is AiOverload::WorkItem)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.items.create
@id("workitems.items.create")
permit(principal,
    action == AiOverload::Action::"workitems.items.create",
    resource is AiOverload::WorkItem);

// workitems.items.decide
@id("workitems.items.decide")
permit(principal,
    action == AiOverload::Action::"workitems.items.decide",
    resource is AiOverload::WorkItem)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.items.edit
@id("workitems.items.edit")
permit(principal,
    action == AiOverload::Action::"workitems.items.edit",
    resource is AiOverload::WorkItem)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.items.get
@id("workitems.items.get")
permit(principal,
    action == AiOverload::Action::"workitems.items.get",
    resource is AiOverload::WorkItem)
when { resource.owner.contains(principal.id) };

// workitems.items.transition
@id("workitems.items.transition")
permit(principal,
    action == AiOverload::Action::"workitems.items.transition",
    resource is AiOverload::WorkItem)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };
