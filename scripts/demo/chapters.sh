#!/usr/bin/env bash
# Defines the order of the demo chapters.
# Source this file in the worker so all chapters share the same runtime and variables.
# The chapters build on one another. Keep those dependencies in mind when editing.

    source "$PROJECT_ROOT/scripts/demo/cases/00-einfuehrung.sh"
    # The scenarios share demo state and depend on earlier scenarios.
    source "$PROJECT_ROOT/scripts/demo/cases/01-runtime-start.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/02-statische-policies.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/03-policy-lebenszyklus.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/04-systemattribut.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/05-subjekt-und-ressourcenattribute.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/06-ungueltige-updates.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/07-fd-entzug-policy.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/08-fd-entzug-attribut.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/09-fd-entzug-zeitgrenze.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/10-utc-zeitbedingungen.sh"
    source "$PROJECT_ROOT/scripts/demo/cases/99-abschluss.sh"
