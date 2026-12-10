// launcher.agents.create
@id("launcher.agents.create")
permit(principal,
    action == AiOverload::Action::"launcher.agents.create",
    resource is AiOverload::LauncherRun);

// launcher.agents.output
@id("launcher.agents.output")
permit(principal,
    action == AiOverload::Action::"launcher.agents.output",
    resource is AiOverload::LauncherRun)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// launcher.agents.read
@id("launcher.agents.read")
permit(principal,
    action == AiOverload::Action::"launcher.agents.read",
    resource is AiOverload::LauncherRun)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) || resource.members.contains(principal.id) };

// launcher.agents.stop
@id("launcher.agents.stop")
permit(principal,
    action == AiOverload::Action::"launcher.agents.stop",
    resource is AiOverload::LauncherRun)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// launcher.harnesses.list
@id("launcher.harnesses.list")
permit(principal,
    action == AiOverload::Action::"launcher.harnesses.list",
    resource is AiOverload::LauncherHarness);
