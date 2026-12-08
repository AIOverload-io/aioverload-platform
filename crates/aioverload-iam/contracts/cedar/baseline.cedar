// iam.apikey.create
@id("iam.apikey.create")
permit(principal,
    action == AiOverload::Action::"iam.apikey.create",
    resource is AiOverload::ApiKey)
when { principal.roles.contains("org-admin") };

// iam.apikey.revoke
@id("iam.apikey.revoke")
permit(principal,
    action == AiOverload::Action::"iam.apikey.revoke",
    resource is AiOverload::ApiKey)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// iam.audit.query
@id("iam.audit.query")
permit(principal,
    action == AiOverload::Action::"iam.audit.query",
    resource is AiOverload::Audit)
when { principal.roles.contains("org-admin") };

// iam.command_proof.mint
@id("iam.command_proof.mint")
permit(principal,
    action == AiOverload::Action::"iam.command_proof.mint",
    resource is AiOverload::CommandProof)
when { resource.id == principal.id };

// iam.delegation.create
@id("iam.delegation.create")
permit(principal,
    action == AiOverload::Action::"iam.delegation.create",
    resource is AiOverload::Delegation)
when { resource.id == principal.id };

// iam.delegation.read
@id("iam.delegation.read")
permit(principal,
    action == AiOverload::Action::"iam.delegation.read",
    resource is AiOverload::Delegation)
when { principal.roles.contains("org-admin") || principal.roles.contains("delegation-reader") || resource.owner.contains(principal.id) };

// iam.delegation.revoke
@id("iam.delegation.revoke")
permit(principal,
    action == AiOverload::Action::"iam.delegation.revoke",
    resource is AiOverload::Delegation)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// iam.deployment_credential.provision
@id("iam.deployment_credential.provision")
permit(principal,
    action == AiOverload::Action::"iam.deployment_credential.provision",
    resource is AiOverload::DeploymentCredential)
when { principal.roles.contains("org-admin") || principal.roles.contains("deployment-provisioner") || resource.id == principal.id };

// iam.deployment_credential.revoke
@id("iam.deployment_credential.revoke")
permit(principal,
    action == AiOverload::Action::"iam.deployment_credential.revoke",
    resource is AiOverload::DeploymentCredential)
when { principal.roles.contains("org-admin") || principal.roles.contains("deployment-provisioner") || resource.owner.contains(principal.id) };

// iam.nats.mint
@id("iam.nats.mint")
permit(principal,
    action == AiOverload::Action::"iam.nats.mint",
    resource is AiOverload::NatsCredentials)
when { principal.roles.contains("org-admin") || resource.id == principal.id };

// iam.principal.create
@id("iam.principal.create")
permit(principal,
    action == AiOverload::Action::"iam.principal.create",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") };

// iam.principal.disable
@id("iam.principal.disable")
permit(principal,
    action == AiOverload::Action::"iam.principal.disable",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") };

// iam.principal.enable
@id("iam.principal.enable")
permit(principal,
    action == AiOverload::Action::"iam.principal.enable",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") };

// iam.principal.list
@id("iam.principal.list")
permit(principal,
    action == AiOverload::Action::"iam.principal.list",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") };

// iam.principal.read
@id("iam.principal.read")
permit(principal,
    action == AiOverload::Action::"iam.principal.read",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") || resource.id == principal.id };

// iam.role.assign
@id("iam.role.assign")
permit(principal,
    action == AiOverload::Action::"iam.role.assign",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") };

// iam.scope.assign
@id("iam.scope.assign")
permit(principal,
    action == AiOverload::Action::"iam.scope.assign",
    resource is AiOverload::Principal)
when { principal.roles.contains("org-admin") };
