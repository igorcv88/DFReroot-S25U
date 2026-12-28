#!/system/bin/sh
# What, on THIS firmware, decides when the boot animation ends — read-only.
#
#   su -c 'sh /sdcard/Download/bootanim_gate_collect.sh'
#
# It reads. It writes nothing outside its own output directory, sets no
# property, arms nothing, reboots nothing. Running it is safe in any boot.
#
# ## Why this exists
#
# Boot `ddf044b1` measured the visible deadline: `mKeyguardDelegate.onDrawn` at
# 16 351 ms, 103 ms BEFORE `sf_stop_bootanim`, with the chain reaching root at
# 19 717 ms. So the chain finishes 3 366 ms after the lock screen is on screen,
# and no reordering of our own work closes that - `docs/EARLY_ROOT.md` has the
# arithmetic.
#
# That leaves one lever the owner had excluded under AGENTS.md 3.13: holding the
# animation open until root lands. The exclusion rested on a premise the owner
# stated on 2026-12-22 - that it would require editing a system partition, which
# on a locked bootloader bricks the device. **That premise does not hold.** A
# non-persistent Android property lives only in the property service's memory,
# and `persist.*` writes to /data; neither touches /system or /vendor, so AVB,
# dm-verity and the bootloader are not involved and there is no brick path.
#
# What IS live is different and documented on this exact device: AGENTS.md 3.6.2.
# Samsung's bootchecker watches boot completion, and this phone has produced two
# unexplained `reboot,rollback_staged_install(bootchecker_timeout)` events with
# no established cause. Delaying boot completion is that watchdog's direct input.
# So the risk is a staged rollback, not a brick - which makes it an OPERATION
# under 3.6.1, needing an operation's evidence, and this script is how that
# evidence starts.
#
# ## The question, stated so a reader can tell whether it was answered
#
# Which named property or init trigger does the code ON THIS DEVICE consult to
# end the animation, and can a process in `u:r:system_server:s0` write it?
#
# Both halves matter. The chain runs inside system_server from ~15.5 s, roughly
# 950 ms before the animation ends, so acting in time is feasible; whether it is
# PERMITTED is a property_contexts question with a definite answer on disk.
#
# ## What it deliberately does NOT do
#
# It names no candidate property for you to try. Three times now this project
# has stated a causal claim ahead of its evidence - two wrong visible deadlines
# and a wrong attribution of the hidden 4 227 ms span - and each was settled by
# reading bytes, not by reasoning. So the property names here come out of the
# binaries that actually read them (`strings` over bootanimation and
# SurfaceFlinger) and out of this firmware's own rc files, never out of AOSP
# recollection. If a block comes back empty, that is a finding: it means the
# gate is not where this script looked.

set -u
PATH=/system/bin:/system/xbin:/vendor/bin
export PATH

TS=$(date +%Y%m%d_%H%M%S)
DIR=/sdcard/Download/dfr_bootanim_gate_$TS
OUT=$DIR/00_answer.txt
mkdir -p "$DIR" || { echo "FATAL cannot create $DIR"; exit 1; }

for b in getprop grep sed awk cat ls tar gzip; do
    command -v "$b" >/dev/null 2>&1 || echo "FATAL missing binary: $b" >> "$OUT"
done
# strings is the one that is often absent on a user build. Its absence changes
# which evidence is available, never whether evidence is required (AGENTS.md 3.3).
HAVE_STRINGS=0
command -v strings >/dev/null 2>&1 && HAVE_STRINGS=1

say() { echo "$@" >> "$OUT"; }
grab() {
    _f=$1; shift
    "$@" > "$DIR/$_f" 2>> "$DIR/_stderr.txt"
    echo "[$_f exit_status=$?] $*" >> "$OUT"
}

say "=== DFReroot boot-animation gate: what ends the animation on this build ==="
say "collected_wallclock=$(date -u +%Y-%m-%dT%H:%M:%SZ)"
say "collected_uptime_s=$(awk '{print $1}' /proc/uptime 2>/dev/null)"
say "uid=$(id -u 2>/dev/null)"
say "context=$(cat /proc/self/attr/current 2>/dev/null | tr -d '\0')"
say "boot_id=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null)"
say "fingerprint=$(getprop ro.build.fingerprint 2>/dev/null)"
say "have_strings=$HAVE_STRINGS"
say ""

# --- 1. the binaries' own answer ----------------------------------------
# The authoritative list of properties the animation path consults is the list
# inside the binaries that consult them. Anything else is a guess about a
# Samsung build from AOSP memory.
if [ "$HAVE_STRINGS" = 1 ]; then
    for f in /system/bin/bootanimation /system/bin/surfaceflinger; do
        [ -f "$f" ] || { say "ABSENT $f"; continue; }
        n=$(echo "$f" | sed 's|.*/||')
        strings "$f" 2>>"$DIR/_stderr.txt" \
            | grep -iE 'boot(anim|complete)|bootanimation|^dev\.|^sys\.|^service\.|^debug\.sf|^persist\.(sys|service)' \
            | sort -u > "$DIR/10_strings_$n.txt"
        say "[10_strings_$n.txt lines=$(wc -l < "$DIR/10_strings_$n.txt")] strings $f"
    done
else
    say "SKIP strings: binary absent. The property names the animation path"
    say "     reads cannot be recovered from this device; sections 2-4 still"
    say "     answer who may WRITE a given name, but not WHICH name to read."
fi

# --- 2. this firmware's init rules --------------------------------------
# Which rc action reacts to which property, including bootchecker's own, whose
# rules 3.6.2 quotes from /system/etc/init/bootchecker.rc.
: > "$DIR/20_rc_rules.txt"
for d in /system/etc/init /system/etc/init/hw /vendor/etc/init /odm/etc/init \
         /system_ext/etc/init /product/etc/init; do
    [ -d "$d" ] || continue
    for f in "$d"/*.rc; do
        [ -f "$f" ] || continue
        if grep -qiE 'bootanim|bootcomplete|boot_completed|bootchecker' "$f" 2>/dev/null; then
            echo "########## $f" >> "$DIR/20_rc_rules.txt"
            grep -niE 'bootanim|bootcomplete|boot_completed|bootchecker|^on |^service |^    (start|stop|restart|setprop|trigger) ' \
                "$f" >> "$DIR/20_rc_rules.txt" 2>/dev/null
            echo "" >> "$DIR/20_rc_rules.txt"
        fi
    done
done
for f in /init.rc /system/etc/init/hw/init.rc; do
    [ -f "$f" ] && { echo "########## $f" >> "$DIR/20_rc_rules.txt"; \
        grep -niE 'bootanim|bootcomplete|boot_completed' "$f" >> "$DIR/20_rc_rules.txt" 2>/dev/null; }
done
say "[20_rc_rules.txt lines=$(wc -l < "$DIR/20_rc_rules.txt")] init rc rules"

# --- 3. who is ALLOWED to write them ------------------------------------
# The half that decides whether this is possible at all. A property our domain
# cannot set is not a lever, however well its name fits.
: > "$DIR/30_property_contexts.txt"
for f in /system/etc/selinux/plat_property_contexts \
         /vendor/etc/selinux/vendor_property_contexts \
         /odm/etc/selinux/odm_property_contexts \
         /system_ext/etc/selinux/system_ext_property_contexts \
         /product/etc/selinux/product_property_contexts \
         /plat_property_contexts /vendor_property_contexts; do
    [ -f "$f" ] || continue
    echo "########## $f" >> "$DIR/30_property_contexts.txt"
    grep -iE 'bootanim|bootcomplete|boot_completed|^dev\.|debug\.sf' "$f" \
        >> "$DIR/30_property_contexts.txt" 2>/dev/null
    echo "" >> "$DIR/30_property_contexts.txt"
done
say "[30_property_contexts.txt lines=$(wc -l < "$DIR/30_property_contexts.txt")] who may set what"

# --- 4. the live values, right now --------------------------------------
# A snapshot taken long after boot says what the END state is, which is the
# baseline a future in-window reading gets compared against. It is NOT evidence
# about the window itself, and must not be read as any (AGENTS.md 3.8).
getprop 2>>"$DIR/_stderr.txt" \
    | grep -iE 'bootanim|bootcomplete|boot_completed|bootchecker|debug\.sf|init\.svc\.(bootanim|surfaceflinger|zygote|bootchecker)' \
    | sort > "$DIR/40_live_props.txt"
say "[40_live_props.txt lines=$(wc -l < "$DIR/40_live_props.txt")] live property snapshot"

# --- 5. corroboration ----------------------------------------------------
grab 50_surfaceflinger.txt dumpsys SurfaceFlinger --display-id
grab 51_window_policy.txt dumpsys window policy
grab 52_activity_boot.txt dumpsys activity service com.android.systemui
grab 53_enhanced_boot_stat.txt cat /proc/enhanced_boot_stat
ls -lZ /system/bin/bootanimation /system/bin/surfaceflinger \
    > "$DIR/54_labels.txt" 2>>"$DIR/_stderr.txt"
say "[54_labels.txt] ls -lZ on the two binaries"

# --- what the terminal gets ----------------------------------------------
say ""
say "=== READ THIS FIRST ==="
say ""
say "1. 10_strings_*.txt names the properties the animation path actually"
say "   consults on THIS build. Empty or absent => the names are unknown and"
say "   nothing below should be read as naming the gate."
say "2. 30_property_contexts.txt says which SELinux domain may SET each one."
say "   A name system_server cannot write is not a lever."
say "3. 20_rc_rules.txt is bootchecker's own wiring - the 3.6.2 risk, not the"
say "   mechanism we are looking for. Read both; do not conflate them."
say ""
say "NOTHING HERE AUTHORISES AN ATTEMPT. It establishes whether an attempt is"
say "even possible. Holding boot completion is the input to a watchdog that has"
say "already rolled this device back twice."

cd /sdcard/Download || exit 1
tar czf "dfr_bootanim_gate_$TS.tar.gz" "dfr_bootanim_gate_$TS" 2>/dev/null
echo ""
echo "=== wrote /sdcard/Download/dfr_bootanim_gate_$TS.tar.gz ==="
echo ""
cat "$OUT"
echo ""
echo "--- properties the animation binaries read (section 1) ---"
cat "$DIR"/10_strings_*.txt 2>/dev/null | sort -u | head -40
echo ""
echo "--- who may set them (section 3) ---"
grep -v '^$' "$DIR/30_property_contexts.txt" 2>/dev/null | head -30
