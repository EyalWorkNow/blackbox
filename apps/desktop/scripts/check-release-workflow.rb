# Invariants of the signing pipeline (docs/ops/code-signing.md), checked in PR CI:
#  1. ci.yml (pull_request) has no ${{ secrets.* }} expression.
#  2. In release-desktop.yml no job both references secrets and runs project build code
#     (npm ci / cargo / tauri build|bundle / stage-helper), and every job that references
#     secrets uses environment desktop-release and runs scripts only from a default-branch
#     checkout (path: trusted).
require "yaml"
wf = ARGV[0] || ".github/workflows"
bad = []
ci = File.read(File.join(wf, "ci.yml"))
bad << "ci.yml references secrets" if ci =~ /\$\{\{\s*secrets\./
rel = YAML.load_file(File.join(wf, "release-desktop.yml"))
build = /npm (ci|install|run)|cargo |tauri (build|bundle)|stage-helper/
rel["jobs"].each do |name, job|
  steps = job["steps"]
  secret = steps.any? { |s| s.to_s.include?("secrets.") }
  builds = steps.any? { |s| s["run"].to_s =~ build }
  bad << "#{name}: secrets + build code in one job" if secret && builds
  next unless secret
  bad << "#{name}: secrets without environment desktop-release" unless job["environment"] == "desktop-release"
  co = steps.find { |s| s["uses"].to_s.start_with?("actions/checkout@") }
  ok = co && co.dig("with", "ref").to_s.include?("default_branch") && co.dig("with", "path") == "trusted"
  bad << "#{name}: scripts not from a default-branch checkout" unless ok
  steps.each do |s|
    r = s["run"].to_s
    r.scan(/bash (\S+\.sh)/).flatten.each { |p| bad << "#{name}: runs #{p} outside trusted/" unless p.start_with?("trusted/") }
  end
  puts "#{name}: secrets=yes build=no env=#{job["environment"]} scripts=trusted"
end
if bad.empty?
  puts "release pipeline invariants: OK"
else
  bad.each { |b| puts "VIOLATION: #{b}" }
  exit 1
end
