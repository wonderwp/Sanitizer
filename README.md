# WonderWp Sanitizer Component

Sanitization capabilities.

## Documentation

- Documentation about the Sanitizer component can be found [here](http://wonderwp.net/Framewok_components/Sanitizer/index.html).
- Testing strategy: [wonderwp/docs/testing.md](https://github.com/wonderwp/wonderwp/blob/chore/deps-max/docs/testing.md)

## Testing

### Unit (CI)

```bash
composer install
composer test
```

### Integration

```bash
wp eval-file vendor/wonderwp/sanitizer/tests/Integration/smoke-sanitizer.php
```
