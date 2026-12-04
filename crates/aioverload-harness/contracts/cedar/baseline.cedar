// harness.sessions.create
@id("harness.sessions.create")
permit(principal,
    action == AiOverload::Action::"harness.sessions.create",
    resource is AiOverload::HarnessSession);

// harness.sessions.events
@id("harness.sessions.events")
permit(principal,
    action == AiOverload::Action::"harness.sessions.events",
    resource is AiOverload::HarnessSession)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// harness.sessions.message
@id("harness.sessions.message")
permit(principal,
    action == AiOverload::Action::"harness.sessions.message",
    resource is AiOverload::HarnessSession)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// harness.sessions.read
@id("harness.sessions.read")
permit(principal,
    action == AiOverload::Action::"harness.sessions.read",
    resource is AiOverload::HarnessSession)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// harness.sessions.stop
@id("harness.sessions.stop")
permit(principal,
    action == AiOverload::Action::"harness.sessions.stop",
    resource is AiOverload::HarnessSession)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// harness.tool.echo
@id("harness.tool.echo")
permit(principal,
    action == AiOverload::Action::"harness.tool.echo",
    resource is AiOverload::HarnessTool);

// harness.tool.exec
@id("harness.tool.exec")
permit(principal,
    action == AiOverload::Action::"harness.tool.exec",
    resource is AiOverload::HarnessTool);

// harness.tool.read_file
@id("harness.tool.read_file")
permit(principal,
    action == AiOverload::Action::"harness.tool.read_file",
    resource is AiOverload::HarnessTool);

// harness.tool.write_file
@id("harness.tool.write_file")
permit(principal,
    action == AiOverload::Action::"harness.tool.write_file",
    resource is AiOverload::HarnessTool);
