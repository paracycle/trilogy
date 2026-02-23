require File.expand_path("../lib/trilogy/version", __FILE__)

Gem::Specification.new do |s|
  s.name = "trilogy"
  s.version = Trilogy::VERSION
  s.authors = ["GitHub Engineering"]
  s.email = "opensource+trilogy@github.com"
  s.license = "MIT"
  s.homepage = "https://github.com/trilogy-libraries/trilogy"
  s.summary = "A friendly MySQL-compatible library for Ruby, pure Ruby implementation"

  gem_files = %w[LICENSE README.md Rakefile trilogy.gemspec]
  gem_files += Dir.glob("lib/**/*.rb")

  s.files = gem_files

  s.require_paths = ["lib"]

  s.required_ruby_version = ">= 3.0"

  s.add_dependency "bigdecimal"
  s.add_dependency "openssl"
  s.add_development_dependency "minitest", "~> 5.5"
  s.add_development_dependency "rake"
end
