// workflows.action.invoke
@id("workflows.action.invoke")
permit(principal,
    action == AiOverload::Action::"workflows.action.invoke",
    resource is AiOverload::ConnectorAction);
