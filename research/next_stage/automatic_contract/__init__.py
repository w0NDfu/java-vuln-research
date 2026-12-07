"""Opt-in, local-only versioned dependency evidence. Does not infer vulnerabilities."""
from .resolver import DependencyResolver, ContractRecovery

__all__ = ['DependencyResolver', 'ContractRecovery']
