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
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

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
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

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
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// workitems.items.import_external
@id("workitems.items.import_external")
permit(principal,
    action == AiOverload::Action::"workitems.items.import_external",
    resource is AiOverload::WorkItem);

// workitems.items.transition
@id("workitems.items.transition")
permit(principal,
    action == AiOverload::Action::"workitems.items.transition",
    resource is AiOverload::WorkItem)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// workitems.projects.archive
@id("workitems.projects.archive")
permit(principal,
    action == AiOverload::Action::"workitems.projects.archive",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.projects.create
@id("workitems.projects.create")
permit(principal,
    action == AiOverload::Action::"workitems.projects.create",
    resource is AiOverload::Project);

// workitems.projects.edit
@id("workitems.projects.edit")
permit(principal,
    action == AiOverload::Action::"workitems.projects.edit",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.projects.get
@id("workitems.projects.get")
permit(principal,
    action == AiOverload::Action::"workitems.projects.get",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// workitems.projects.items
@id("workitems.projects.items")
permit(principal,
    action == AiOverload::Action::"workitems.projects.items",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// workitems.projects.list
@id("workitems.projects.list")
permit(principal,
    action == AiOverload::Action::"workitems.projects.list",
    resource is AiOverload::Project);

// workitems.projects.members_add
@id("workitems.projects.members_add")
permit(principal,
    action == AiOverload::Action::"workitems.projects.members_add",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.projects.members_remove
@id("workitems.projects.members_remove")
permit(principal,
    action == AiOverload::Action::"workitems.projects.members_remove",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.projects.repositories_add
@id("workitems.projects.repositories_add")
permit(principal,
    action == AiOverload::Action::"workitems.projects.repositories_add",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.projects.repositories_remove
@id("workitems.projects.repositories_remove")
permit(principal,
    action == AiOverload::Action::"workitems.projects.repositories_remove",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// workitems.projects.restore
@id("workitems.projects.restore")
permit(principal,
    action == AiOverload::Action::"workitems.projects.restore",
    resource is AiOverload::Project)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };
