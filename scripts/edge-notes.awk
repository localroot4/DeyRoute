# edge-notes.awk CHANGELOG.md: the "What's new" text of an edge release.
# The first three ### sections under [Unreleased]; when [Unreleased] has
# none (right after a stable release), those of the next version instead.
/^## \[/ {
	if (n > 0) exit
	if (on || /^## \[Unreleased\]/) { on = 1; next }
}
on {
	if (!seen && /^$/) next
	seen = 1
	if (/^### /) n++
	if (n > 3) exit
	print
}
