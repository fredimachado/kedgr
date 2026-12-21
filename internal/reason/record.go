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

// RecordOf constructs a bounded public Record from typed values.
// A category over MaxCategoryBytes becomes Fixed(OperationFailed); a nonempty explanation
// that does not fit the explanation limit becomes Fixed(OperationFailed) rather than zero.
func RecordOf(cat, explanation Reason) Record {
	if !cat.IsZero() && (len(cat.text) > MaxCategoryBytes || !isPrintableASCII(cat.text)) {
		cat = Fixed(OperationFailed)
	}
	if !explanation.IsZero() && !explanation.FitsExplanation() {
		explanation = Fixed(OperationFailed)
	}
	return Record{category: cat, reason: explanation}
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
	var expFixed bool
	if reasonCode != "" {
		exp, expFixed, err = restoreExplanation(reasonCode, text, advice)
		if err != nil {
			return Record{}, err
		}
		switch exp.kind {
		case evidence:
		case actionable:
			if cat.IsZero() || cat.code != exp.code || cat.text != exp.text {
				return Record{}, errors.New("actionable explanation must match category")
			}
			cat.advice = exp.advice
		case category:
			if !expFixed {
				return Record{}, errors.New("category explanation must use a fixed code")
			}
		default:
			return Record{}, errors.New("unsupported explanation kind")
		}
	}

	return Record{category: cat, reason: exp}, nil
}

func restoreCategory(code Code, text string) (Reason, error) {
	if len(code) > MaxCodeBytes || !isPrintableASCII(string(code)) {
		return Reason{}, errors.New("invalid category code")
	}
	if len(text) > MaxCategoryBytes || !isPrintableASCII(text) {
		return Reason{}, errors.New("invalid category text")
	}
	if fixed, ok := fixedByCode[code]; ok {
		if fixed.kind == evidence {
			return Reason{}, errors.New("evidence code cannot be a category")
		}
		if text != fixed.text {
			return Reason{}, errors.New("fixed category text mismatch")
		}
		return fixed, nil
	}
	spec, ok := parameterisedByCode[code]
	if !ok {
		return Reason{}, errors.New("unknown category code")
	}
	if spec.kind == evidence {
		return Reason{}, errors.New("evidence code cannot be a category")
	}
	return Reason{code: code, text: text, kind: spec.kind}, nil
}

func restoreExplanation(code Code, text, advice string) (Reason, bool, error) {
	if len(code) > MaxCodeBytes || !isPrintableASCII(string(code)) {
		return Reason{}, false, errors.New("invalid reason code")
	}
	if len(text) > MaxExplanationBytes || !isPrintableASCII(text) {
		return Reason{}, false, errors.New("invalid reason text")
	}
	if advice != "" {
		if len(advice) > MaxAdviceBytes || !isPrintableASCII(advice) || !strings.HasSuffix(text, advice) {
			return Reason{}, false, errors.New("invalid advice")
		}
	}
	if fixed, ok := fixedByCode[code]; ok {
		if text != fixed.text || advice != fixed.advice {
			return Reason{}, false, errors.New("fixed reason mismatch")
		}
		return fixed, true, nil
	}
	spec, ok := parameterisedByCode[code]
	if !ok {
		return Reason{}, false, errors.New("unknown reason code")
	}
	if advice != "" && !spec.allowsAdvice {
		return Reason{}, false, errors.New("code does not allow advice")
	}
	return Reason{code: code, text: text, advice: advice, kind: spec.kind}, false, nil
}
