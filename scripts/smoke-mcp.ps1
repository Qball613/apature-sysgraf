# Drives apature-sysgraf serve over stdio with a scripted MCP session and prints responses.
param([string]$Exe = ".\target\debug\apature-sysgraf.exe", [string]$Root = ".")
$msgs = @(
  '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"smoke","version":"0"}}}',
  '{"jsonrpc":"2.0","method":"notifications/initialized"}',
  '{"jsonrpc":"2.0","id":2,"method":"tools/list"}',
  '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"search_web","arguments":{"query":"write through delta","max_tokens":300}}}',
  '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"upsert_web_delta","arguments":{"node_id":"concept::write_through","kind":"concept","summary":"Agents push graph updates in the same turn as their edit so the index never goes stale.","invariants":["Agent summaries are never overwritten by AST re-index or LLM distill"],"edges":[{"dst":"upsert_delta","rel":"IMPLEMENTED_BY","rationale":"tool entry point"},{"dst":"merge_file","rel":"CONSTRAINED_BY","rationale":"preserves non-ast summaries"}]}}}',
  '{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"traverse_node","arguments":{"node_id":"concept::write_through"}}}',
  '{"jsonrpc":"2.0","id":6,"method":"tools/call","params":{"name":"read_exact_span","arguments":{"node_id":"Budget::push"}}}',
  '{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"traverse_node","arguments":{"node_id":"new"}}}',
  '{"jsonrpc":"2.0","id":8,"method":"bogus"}'
)
$out = ($msgs -join "`n") | & $Exe --root $Root serve
foreach ($line in $out) {
  $j = $line | ConvertFrom-Json
  if ($j.result.tools) { "id=$($j.id) tools: " + (($j.result.tools | ForEach-Object name) -join ', ') }
  elseif ($j.result.content) { "id=$($j.id) isError=$($j.result.isError)`n" + $j.result.content[0].text }
  else { "id=$($j.id) " + ($j | ConvertTo-Json -Compress -Depth 6) }
}
