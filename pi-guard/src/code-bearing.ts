const settingsDirectories = new Set([".git", ".pi", ".claude", ".vscode"]);
const filenames = new Set([
	".envrc", "package.json", "package-lock.json", "npm-shrinkwrap.json", "bun.lock", "bun.lockb", "yarn.lock", "pnpm-lock.yaml",
	"cargo.toml", "cargo.lock", "pyproject.toml", "poetry.lock", "uv.lock", "package.swift", "package.resolved", "go.mod", "go.sum",
	"makefile", "gnumakefile", "justfile", "build.rs", "setup.py", "conftest.py",
	"gemfile", "gemfile.lock", "rakefile", "composer.json", "composer.lock", "cmakelists.txt", "meson.build",
	"build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts", "gradlew", "pom.xml", "mix.exs",
	"deno.json", "deno.jsonc", "taskfile.yml", "tox.ini", "noxfile.py", "setup.cfg", "mise.toml", ".tool-versions",
	".npmrc", ".yarnrc", ".yarnrc.yml",
]);

/** Files that package managers, builds, tests or local tools can act on before commit. */
export function isCodeBearingPath(file: string): boolean {
	const parts = file.toLowerCase().split("/");
	const basename = parts[parts.length - 1];
	return filenames.has(basename) || /\.(?:gemspec|cmake|config\.[mc]?[jt]s)$/.test(basename) || parts.some((part) => settingsDirectories.has(part));
}
