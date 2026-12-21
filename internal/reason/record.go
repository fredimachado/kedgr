package reason

import (
	"errors"
	"strings"
)

// Record pairs the operation's public category (error) with its bounded public explanation (reason).
type Record struct {
	category Reason
	reason   Reason
}

// RecordOf constructs a validated, bounded public Record from typed values.
// A category over MaxCategoryBytes becomes Fixed(OperationFailed). If the resulting
// (category, explanation) pair violates record invariants (for example a non-step
// category-only explanation, an explanation exceeding MaxExplanationBytes, or a
// mismatched actionable explanation), RecordOf returns the zero Record.
func RecordOf(cat, explanation Reason) Record {
	if !cat.IsZero() && (len(cat.text) > MaxCategoryBytes || !isPrintableASCII(cat.text)) {
		cat = Fixed(OperationFailed)
	}
	rec, err := validateRecord(cat, explanation)
	if err != nil {
		return Record{}
	}
	return rec
}

func (r Record) Category() Reason { return r.category }
func (r Record) Reason() Reason   { return r.reason }
func (r Record) IsZero() bool     { return r.category.IsZero() && r.reason.IsZero() }

// Restore reconstructs a validated typed Record from persisted operation columns and metadata.
// It is a storage compatibility boundary, permitted only from the state decoder and its tests.
func Restore(categoryCode, reasonCode Code, categoryText, text, advice string) (Record, error) {
	if categoryCode == "" && reasonCode == "" {
		return Record{}, errors.New("empty reason record")
	}
	if (categoryCode == "") != (categoryText == "") {
		return Record{}, errors.New("inconsistent category code and text")
	}
	if (reasonCode == "") != (text == "") {
		return Record{}, errors.New("inconsistent reason code and text")
	}
	if reasonCode == "" && advice != "" {
		return Record{}, errors.New("advice requires an explanation")
	}

	var cat Reason
	var err error
	if categoryCode != "" {
		cat, err = restoreCategory(categoryCode, categoryText)
		if err != nil {
			return Record{}, err
		}
	}

	var exp Reason
	if reasonCode != "" {
		exp, err = restoreExplanation(reasonCode, text, advice)
		if err != nil {
			return Record{}, err
		}
	}

	return validateRecord(cat, exp)
}

// validateRecord enforces the shared invariants for both RecordOf and Restore:
// non-empty record, valid bounded category and explanation, and a relationship the
// writer can produce (evidence, matching actionable category, a fixed step, or
// RecoveryResolved carrying a prior actionable explanation).
func validateRecord(cat, exp Reason) (Record, error) {
	if cat.IsZero() && exp.IsZero() {
		return Record{}, errors.New("empty reason record")
	}
	if !cat.IsZero() {
		if err := checkCategoryReason(cat); err != nil {
			return Record{}, err
		}
	}
	if !exp.IsZero() {
		if err := checkExplanationReason(exp); err != nil {
			return Record{}, err
		}
		switch exp.kind {
		case evidence:
		case actionable:
			if !cat.IsZero() && cat.code == RecoveryResolved {
				break
			}
			if cat.IsZero() || cat.code != exp.code || cat.text != exp.text {
				return Record{}, errors.New("actionable explanation must match category")
			}
			cat.advice = exp.advice
		case category:
			if !fixedSteps[exp.code] {
				return Record{}, errors.New("category explanation must use a fixed step")
			}
		default:
			return Record{}, errors.New("unsupported explanation kind")
		}
	}
	return Record{category: cat, reason: exp}, nil
}

func checkCategoryReason(cat Reason) error {
	if len(cat.code) > MaxCodeBytes || !isPrintableASCII(string(cat.code)) {
		return errors.New("invalid category code")
	}
	if len(cat.text) > MaxCategoryBytes || !isPrintableASCII(cat.text) {
		return errors.New("invalid category text")
	}
	if cat.kind == evidence {
		return errors.New("evidence code cannot be a category")
	}
	if fixed, ok := fixedByCode[cat.code]; ok {
		if cat.text != fixed.text || cat.kind != fixed.kind {
			return errors.New("fixed category mismatch")
		}
		return nil
	}
	spec, ok := parameterisedByCode[cat.code]
	if !ok {
		return errors.New("unknown category code")
	}
	if cat.kind != spec.kind {
		return errors.New("parameterised category kind mismatch")
	}
	return nil
}

func checkExplanationReason(exp Reason) error {
	if len(exp.code) > MaxCodeBytes || !isPrintableASCII(string(exp.code)) {
		return errors.New("invalid reason code")
	}
	if !exp.FitsExplanation() {
		return errors.New("invalid reason text")
	}
	if exp.advice != "" {
		if len(exp.advice) > MaxAdviceBytes || !isPrintableASCII(exp.advice) || !strings.HasSuffix(exp.text, exp.advice) {
			return errors.New("invalid advice")
		}
	}
	if fixed, ok := fixedByCode[exp.code]; ok {
		if exp.text != fixed.text || exp.advice != fixed.advice || exp.kind != fixed.kind {
			return errors.New("fixed reason mismatch")
		}
		return nil
	}
	spec, ok := parameterisedByCode[exp.code]
	if !ok {
		return errors.New("unknown reason code")
	}
	if exp.kind != spec.kind {
		return errors.New("parameterised reason kind mismatch")
	}
	if exp.advice != "" && !spec.allowsAdvice {
		return errors.New("code does not allow advice")
	}
	return nil
}

func restoreCategory(code Code, text string) (Reason, error) {
	if fixed, ok := fixedByCode[code]; ok {
		if text != fixed.text {
			return Reason{}, errors.New("fixed category text mismatch")
		}
		return fixed, nil
	}
	spec, ok := parameterisedByCode[code]
	if !ok {
		return Reason{}, errors.New("unknown category code")
	}
	return Reason{code: code, text: text, kind: spec.kind}, nil
}

func restoreExplanation(code Code, text, advice string) (Reason, error) {
	if fixed, ok := fixedByCode[code]; ok {
		if text != fixed.text || advice != fixed.advice {
			return Reason{}, errors.New("fixed reason mismatch")
		}
		return fixed, nil
	}
	spec, ok := parameterisedByCode[code]
	if !ok {
		return Reason{}, errors.New("unknown reason code")
	}
	return Reason{code: code, text: text, advice: advice, kind: spec.kind}, nil
}
