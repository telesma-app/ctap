#!/usr/bin/env bash
# Prints a Markdown coverage summary for the unit tests alone and for the unit
# tests merged with the emulator run.
#
# Usage: coverage-summary.sh UNIT_DIR EMULATOR_DIR
# Both directories hold data written with -test.gocoverdir.
#
# With COVERAGE_MIN set to a percentage, the script fails when the merged total
# is below it.
set -eu
export LC_ALL=C

unit=$1
emulator=$2
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

go tool covdata textfmt -i="$unit" -o="$work/unit.out"
go tool covdata textfmt -i="$unit,$emulator" -o="$work/merged.out"

total() {
	go tool cover -func="$1" | awk 'END { print $NF }'
}

echo "## Coverage"
echo
echo "| Tests | Statements |"
echo "|---|---|"
echo "| Unit | $(total "$work/unit.out") |"
merged=$(total "$work/merged.out")
echo "| Unit and emulator | $merged |"

if [ -n "${COVERAGE_MIN:-}" ]; then
	echo "| Required | $COVERAGE_MIN% |"
fi
echo
echo "<details><summary>Packages</summary>"
echo
echo "| Package | Unit | Unit and emulator |"
echo "|---|---|---|"

# A profile line is "file:range statements count".
awk '
	FNR == 1 { file++; next }
	{
		package = $1
		sub(/\/[^\/]*$/, "", package)
		sub(/^github\.com\/telesma-app\/ctap\/?/, "", package)
		if (package == "") package = "."

		statements[package] = statements[package] + (file == 1 ? $2 : 0)
		if ($3 > 0) covered[file, package] += $2
	}
	END {
		for (package in statements) {
			if (statements[package] == 0) continue

			printf "| %s | %.1f%% | %.1f%% |\n", package,
				100 * covered[1, package] / statements[package],
				100 * covered[2, package] / statements[package]
		}
	}
' "$work/unit.out" "$work/merged.out" | sort

echo
echo "</details>"

if [ -n "${COVERAGE_MIN:-}" ] && awk -v got="${merged%\%}" -v want="$COVERAGE_MIN" 'BEGIN { exit !(got < want) }'; then
	echo
	echo "Coverage $merged is below the required $COVERAGE_MIN%."
	echo "Coverage $merged is below the required $COVERAGE_MIN%." >&2
	exit 1
fi
