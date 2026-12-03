// bridge.deployments.message
@id("bridge.deployments.message")
permit(principal,
    action == AiOverload::Action::"bridge.deployments.message",
    resource is AiOverload::BridgeDeployment)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };

// bridge.deployments.stop
@id("bridge.deployments.stop")
permit(principal,
    action == AiOverload::Action::"bridge.deployments.stop",
    resource is AiOverload::BridgeDeployment)
when { principal.roles.contains("org-admin") || resource.owner.contains(principal.id) };
