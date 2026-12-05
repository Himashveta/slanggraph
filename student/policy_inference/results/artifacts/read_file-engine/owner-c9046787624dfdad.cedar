@id("bound-tool:call")
permit (
  principal,
  action == slangGraph::Action::"call",
  resource == slangGraph::Tool::"read_file"
);

@id("bound-tool:fsjoin:read")
permit (
  principal,
  action == slangGraph::Action::"fsjoin::read",
  resource
) when {
  context.tool == slangGraph::Tool::"read_file"
};
