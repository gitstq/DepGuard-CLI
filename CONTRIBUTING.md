# Contributing to DepGuard-CLI

Thank you for your interest in contributing to DepGuard-CLI! 🎉

## How to Contribute

### Reporting Bugs
1. Check if the bug has already been reported in [Issues](https://github.com/gitstq/DepGuard-CLI/issues)
2. If not, create a new issue with:
   - Clear description of the bug
   - Steps to reproduce
   - Expected vs actual behavior
   - Your environment (OS, Python version, package manager)

### Suggesting Features
1. Open an issue with the `[Feature Request]` label
2. Describe the feature and its use case
3. Explain why it would be useful for other users

### Submitting Pull Requests
1. Fork the repository
2. Create a feature branch: `git checkout -b feature/your-feature-name`
3. Make your changes
4. Add tests for new functionality
5. Ensure all tests pass: `python -m pytest tests/`
6. Commit with conventional commits: `feat: add new scanner`
7. Push to your fork: `git push origin feature/your-feature-name`
8. Open a Pull Request

### Code Style
- Follow PEP 8 guidelines
- Use type hints where possible
- Add docstrings to all public functions
- Keep functions focused and small
- Zero external dependencies policy

### Commit Convention
- `feat:` New features
- `fix:` Bug fixes
- `docs:` Documentation changes
- `refactor:` Code refactoring
- `test:` Test additions/changes
- `chore:` Maintenance tasks
