// iam.apikey.create
@id("iam.apikey.create")
permit(principal,
    action == AiOverload::Action::"iam.apikey.create",
    resource is AiOverload::ApiKey)
when { "org-admin" in principal.roles };

// iam.audit.query
@id("iam.audit.query")
permit(principal,
    action == AiOverload::Action::"iam.audit.query",
    resource is AiOverload::Audit)
when { "org-admin" in principal.roles };

// iam.delegation.create
@id("iam.delegation.create")
permit(principal,
    action == AiOverload::Action::"iam.delegation.create",
    resource is AiOverload::Delegation)
when { resource.id == principal.id };

// iam.nats.mint
@id("iam.nats.mint")
permit(principal,
    action == AiOverload::Action::"iam.nats.mint",
    resource is AiOverload::NatsCredentials)
when { "org-admin" in principal.roles || resource.id == principal.id };

// iam.principal.create
@id("iam.principal.create")
permit(principal,
    action == AiOverload::Action::"iam.principal.create",
    resource is AiOverload::Principal)
when { "org-admin" in principal.roles };

// iam.principal.list
@id("iam.principal.list")
permit(principal,
    action == AiOverload::Action::"iam.principal.list",
    resource is AiOverload::Principal)
when { "org-admin" in principal.roles };

// iam.principal.read
@id("iam.principal.read")
permit(principal,
    action == AiOverload::Action::"iam.principal.read",
    resource is AiOverload::Principal)
when { "org-admin" in principal.roles || resource.id == principal.id };

// iam.role.assign
@id("iam.role.assign")
permit(principal,
    action == AiOverload::Action::"iam.role.assign",
    resource is AiOverload::Principal)
when { "org-admin" in principal.roles };
