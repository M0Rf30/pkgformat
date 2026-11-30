package apt

import (
	"errors"
	"slices"

	"github.com/M0Rf30/pkgformat/deb"
)

// The search of ResolveDeps backtracks chronologically: when a goal fails,
// the choices made before it are revised one by one, even those the failure
// has nothing to do with. A goal that cannot be met for reasons of its own,
// after k unrelated choices of two candidates each, would be retried 2^k
// times. So a failed choice is remembered together with the state it read
// from before it began; reaching the same goal again, with the same upgrades
// pending and that state unchanged, it fails again without being searched.
// The search is a function of that state alone, so this is exact.

// maxFailMemos bounds the failures remembered per goal.
const maxFailMemos = 16

type readKind uint8

const (
	// readSlot is the selection of slot key: val, or none.
	readSlot readKind = iota
	// readNeg is the list of selections that Conflict with or Break name key.
	readNeg
	// readEmitted is the list of listed selections that depend on what
	// val (installed) is or provides.
	readEmitted
)

// stateRead is one look at the search state. at holds the undo-log position
// that made the value seen (-1 for none), ats that of each list entry: a
// failure ignores what its own search made.
type stateRead struct {
	kind readKind
	key  string
	val  *pkg
	at   int
	list []*pkg
	ats  []int
}

type readKey struct {
	kind readKind
	key  string
	val  *pkg
}

// upgradeKey identifies a pending upgrade goal.
type upgradeKey struct {
	upgrade, owner *pkg
	group          *deb.Relation
}

// failMemo is a failure of the goal at a node: the upgrades pending, the
// state read and the error.
type failMemo struct {
	pending []upgradeKey
	reads   []stateRead
	err     error
}

// negOwners lists the selections that Conflict with or Break name.
func (r *resolution) negOwners(name string) []*pkg {
	owners := r.neg[name]

	ats := make([]int, len(owners))
	for i, o := range owners {
		ats[i] = r.selAt[o.slot]
	}

	r.reads = append(r.reads, stateRead{kind: readNeg, key: name, list: owners, ats: ats})

	return owners
}

// emittedDependents lists, in selection order, the selections already listed
// that depend on old, by name or on a name it provides.
func (r *resolution) emittedDependents(old *pkg) []*pkg {
	affected := append([]string{old.Name}, providedNames(old)...)

	var (
		out []*pkg
		ats []int
	)

	for _, key := range r.selOrder {
		q := r.sel[key]

		at, ok := r.emitted[q]
		if ok && dependsOn(q, affected) {
			out = append(out, q)
			ats = append(ats, at)
		}
	}

	r.reads = append(r.reads, stateRead{kind: readEmitted, val: old, list: out, ats: ats})

	return out
}

// distinct drops repeats of one error value, which a remembered failure
// returns each time it is met again; nesting the repeats would grow the
// error tree exponentially.
func distinct(errs []error) []error {
	out := errs[:1]

	for _, err := range errs[1:] {
		if !slices.Contains(out, err) {
			out = append(out, err)
		}
	}

	return out
}

// dependsOn reports whether a Pre-Depends or Depends of q names one of names.
func dependsOn(q *pkg, names []string) bool {
	for _, groups := range [][]deb.Alternatives{q.PreDepends, q.Depends} {
		for _, group := range groups {
			if slices.ContainsFunc(group, func(rel deb.Relation) bool { return slices.Contains(names, rel.Name) }) {
				return true
			}
		}
	}

	return false
}

// pendingUpgrades identifies the upgrade goals still queued.
func (r *resolution) pendingUpgrades() []upgradeKey {
	pending := r.upgrades[r.upgradeHead:]
	if len(pending) == 0 {
		return nil
	}

	keys := make([]upgradeKey, len(pending))
	for i := range pending {
		keys[i] = upgradeKey{upgrade: pending[i].upgrade, owner: pending[i].owner, group: &pending[i].group[0]}
	}

	return keys
}

// chooseOnce is choose for the goal at list, failing at once when the same
// goal already failed in the same state.
func (r *resolution) chooseOnce(list *node) (bool, error) {
	pending := r.pendingUpgrades()

	for _, m := range r.failed[list] {
		if slices.Equal(m.pending, pending) && r.stillSees(m.reads) {
			return false, m.err
		}
	}

	start, mark := len(r.reads), len(r.undo)

	done, err := r.choose(&list.g, list.next)
	if err == nil || errors.Is(err, ErrDependencyDepth) || errors.Is(err, ErrResolveLimit) {
		return done, err
	}

	reads := outsideReads(r.reads[start:], mark)
	r.reads = append(r.reads[:start], reads...)

	memos := r.failed[list]
	if len(memos) == maxFailMemos {
		memos = memos[1:]
	}

	r.failed[list] = append(memos, failMemo{pending: pending, reads: reads, err: err})

	return false, err
}

// stillSees reports whether the state reads the same as when the memo was
// made. It reads through the logging accessors, so that an enclosing failure
// depends on the same state.
func (r *resolution) stillSees(reads []stateRead) bool {
	for i := range reads {
		rd := &reads[i]

		switch rd.kind {
		case readSlot:
			if r.selected(rd.key) != rd.val {
				return false
			}
		case readNeg:
			if !slices.Equal(r.negOwners(rd.key), rd.list) {
				return false
			}
		case readEmitted:
			if !slices.Equal(r.emittedDependents(rd.val), rd.list) {
				return false
			}
		}
	}

	return true
}

// outsideReads keeps, once each, the reads of state that existed before the
// undo-log position mark: the state a failure depends on.
func outsideReads(reads []stateRead, mark int) []stateRead {
	seen := make(map[readKey]bool, len(reads))

	var out []stateRead

	for _, rd := range reads {
		k := readKey{kind: rd.kind, key: rd.key, val: rd.val}
		if rd.kind == readSlot && rd.at >= mark {
			continue // selected by the failure's own search
		}

		if seen[k] {
			continue
		}

		seen[k] = true

		if rd.kind != readSlot {
			var (
				list []*pkg
				ats  []int
			)

			for i, at := range rd.ats {
				if at < mark {
					list = append(list, rd.list[i])
					ats = append(ats, at)
				}
			}

			rd.list, rd.ats = list, ats
		}

		out = append(out, rd)
	}

	return out
}
