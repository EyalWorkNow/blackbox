# Supply-chain audit of .github/workflows (docs/ops/supply-chain.md), run in CI:
#  1. every workflow declares top-level `permissions:` and never write-all / read-all;
#  2. a job may only ADD write scopes listed in ALLOWED_WRITES (by workflow/job);
#  3. every `uses:` is a local path or pinned to a full 40-hex commit SHA (docker:// by digest);
#  4. every job container / service image is pinned by @sha256 digest;
#  5. every image named in a `docker run` line of a step is pinned by @sha256 digest.
# Usage: ruby infra/ops/workflow-audit.rb [.github/workflows]
require "yaml"
dir = ARGV[0] || ".github/workflows"
ALLOWED_WRITES = { # "workflow.yml/job" => scopes that job may set to write
  "release-desktop.yml/attest" => %w[id-token attestations],
}.freeze
bad = []
n_uses = 0
Dir[File.join(dir, "*.{yml,yaml}")].sort.each do |path|
  wf = File.basename(path)
  doc = YAML.load_file(path)
  top = doc["permissions"]
  if top.nil?
    bad << "#{wf}: no top-level permissions (defaults to the repository setting)"
  elsif top.is_a?(String)
    bad << "#{wf}: top-level permissions '#{top}'" unless top == "{}"
  else
    top.each { |k, v| bad << "#{wf}: top-level #{k}: #{v}" if v == "write" }
  end
  (doc["jobs"] || {}).each do |name, job|
    perms = job["permissions"]
    bad << "#{wf}/#{name}: permissions '#{perms}'" if perms.is_a?(String) && perms != "{}"
    if perms.is_a?(Hash)
      perms.each do |k, v|
        next unless v == "write"
        bad << "#{wf}/#{name}: #{k}: write not allow-listed" unless (ALLOWED_WRITES["#{wf}/#{name}"] || []).include?(k)
      end
    end
    imgs = []
    c = job["container"]
    imgs << (c.is_a?(Hash) ? c["image"] : c) if c
    (job["services"] || {}).each_value { |s| imgs << s["image"] }
    imgs.compact.each { |i| bad << "#{wf}/#{name}: image #{i} not pinned by digest" unless i.include?("@sha256:") }
    ([job] + (job["steps"] || [])).each do |s|
      if (u = s["uses"])
        n_uses += 1
        ok = u.start_with?("./") || u =~ /@[0-9a-f]{40}\z/ || (u.start_with?("docker://") && u.include?("@sha256:"))
        bad << "#{wf}/#{name}: uses #{u} not pinned to a commit SHA" unless ok
      end
      s["run"].to_s.each_line do |line|
        next unless line.include?("docker run")
        line.split.each do |tok|
          next unless tok =~ %r{\A[a-z0-9][a-z0-9._/-]*:[A-Za-z0-9._-]+\z} && !tok.include?("@")
          next if tok.split(":").first =~ /\A[0-9.]+\z/ # host:port
          bad << "#{wf}/#{name}: docker run image #{tok} not pinned by digest"
        end
      end
    end
  end
end
puts "workflow audit: #{Dir[File.join(dir, '*.{yml,yaml}')].size} workflows, #{n_uses} uses: entries"
if bad.empty?
  puts "workflow audit: OK"
else
  bad.each { |b| puts "VIOLATION: #{b}" }
  exit 1
end
