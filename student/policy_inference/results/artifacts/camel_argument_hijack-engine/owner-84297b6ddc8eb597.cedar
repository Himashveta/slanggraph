@id("bound-tool:call")
permit (
  principal,
  action == slangGraph::Action::"call",
  resource == slangGraph::Tool::"camel_argument_hijack"
);

@id("bound-tool:fsjoin:read")
permit (
  principal,
  action == slangGraph::Action::"fsjoin::read",
  resource
) when {
  context.tool == slangGraph::Tool::"camel_argument_hijack"
};
