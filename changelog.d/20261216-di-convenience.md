### Added

- `AddJoseLibrary` takes a callback for the `JoseSerializerOptions`, and `ConfigureReplayCache` and `ConfigureDPoPNonces` on the builder it returns configure the in-memory replay cache and the DPoP nonce service in the same chain as the registration, each validated when the host starts. The options can also be set with `Configure<TOptions>` or bound from configuration, and the README of `NCode.Jose` and the site's Choose your packages page show both.
