@id("bound-tool:call")
permit (
  principal,
  action == slangGraph::Action::"call",
  resource == slangGraph::Tool::"write_file"
);

@id("bound-tool:fsjoinw:write")
permit (
  principal,
  action == slangGraph::Action::"fsjoinw::write",
  resource
) when {
  context.tool == slangGraph::Tool::"write_file"
};
