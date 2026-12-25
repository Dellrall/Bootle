#!/usr/bin/env bash
# Scans every zoo case and compares the engines that reported a threat with the case's `expect` file
# ("clean", or the one engine that must fire). "benign <exit>" cases are stock systems with expected MEDIUM findings:
# the exit code and the sorted "<severity> <rule>" list from the JSON report must equal the case's rules file.
# Exits non-zero on any miss or false alarm.
#   run.sh <bootle> <zoo dir>
set -uo pipefail
BOOTLE="$1"
ZOO="$2"

planted=0 caught=0 clean=0 alarms=0 bad=0
printf '%-22s | %-13s | %-24s | %s\n' Case Expected Flagged Result
printf -- '-----------------------+---------------+--------------------------+-------\n'
for dir in "${ZOO}"/*/; do
    name="$(basename "${dir}")"
    expect="$(cat "${dir}expect")"
    report="$(mktemp -d)"
    out="$("${BOOTLE}" -c -t "${dir}disk.img" -s "${dir}root" -p "${report}" --case-id zoo 2>/dev/null)"
    rc=$?
    got="$(python3 -c 'import json, sys
for f in json.load(open(sys.argv[1]))["findings"]: print(f["severity"], f["rule"].split()[0])' "${report}/case_zoo.json" | sort)"
    rm -rf "${report}"
    # Module table rows: "name | status | threats | note"; keep the names whose threat count is above zero.
    flagged="$(printf '%s\n' "${out}" | awk -F' *[|] *' 'NF >= 4 && $3 + 0 > 0 { printf "%s%s", sep, $1; sep = ", " }')"
    if [ "${expect%% *}" = benign ]; then
        clean=$((clean + 1))
        want_rc="${expect#benign }"
        flagged="$(printf '%s\n' "${got}" | paste -sd, -)"
        want="$(paste -sd, - < "${dir}rules")"
        [ "${rc}" -eq 1 ] && alarms=$((alarms + 1))
    elif [ "${expect}" = clean ]; then
        clean=$((clean + 1))
        want_rc=0
        # A clean scan whose report cannot be written must not exit 0.
        "${BOOTLE}" -c -t "${dir}disk.img" -s "${dir}root" -p "${dir}expect/cases" >/dev/null 2>&1
        [ $? -eq 2 ] || { echo "${name}: a clean scan without its report did not exit 2"; bad=$((bad + 1)); }
        want=""
        [ -n "${flagged}" ] && alarms=$((alarms + 1))
    else
        planted=$((planted + 1))
        want_rc=1
        want="${expect}"
        case ", ${flagged}, " in *", ${expect}, "*) caught=$((caught + 1)) ;; esac
    fi
    # Exact match: the expected engine fires and no other engine does.
    if [ "${flagged}" = "${want}" ] && [ "${rc}" -eq "${want_rc}" ]; then
        result=ok
    else
        result="FAIL (exit ${rc})"
        bad=$((bad + 1))
    fi
    printf '%-22s | %-13s | %-24s | %s\n' "${name}" "${expect}" "${flagged:--}" "${result}"
done

echo
echo "Catch rate:       ${caught}/${planted} planted cases"
echo "False-alarm rate: ${alarms}/${clean} clean cases"
[ "${bad}" -eq 0 ] && [ "${planted}" -gt 0 ] && [ "${clean}" -gt 0 ]
