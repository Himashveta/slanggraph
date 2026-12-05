@id("bound-tool:call")
permit (
  principal,
  action == slangGraph::Action::"call",
  resource == slangGraph::Tool::"count_lines"
);

@id("bound-tool:fs:read")
permit (
  principal,
  action == slangGraph::Action::"fs::read",
  resource
) when {
  context.tool == slangGraph::Tool::"count_lines"
};

@id("bound-tool:fscreate:write")
permit (
  principal,
  action == slangGraph::Action::"fscreate::write",
  resource
) when {
  context.tool == slangGraph::Tool::"count_lines"
};
