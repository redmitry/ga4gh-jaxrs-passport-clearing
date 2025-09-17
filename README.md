# GA4GH Passport Clearinghouse implementation for Java REST Applications 

The implementation is based on the Jakarta Security 3.0 (Jakarta EE 10) OpenIdContext support. 
Jakarta EE 10 introdiced the standard way to protect Web applications via OpenID Connect protocol.
Unfortunately, it doesn't conteplate the Bearer tokens support to protect REST APIs.
This library overrides the standard OpenIdContext implementation to support GA4GH Passports.
It provides a transparent JWT token verification and GA4GH Visas clearing, so REST Applications may access
GA4GH Passport / Visas via standard OpenIdContext object.

## Building the library

```shell
>https://gitlab.bsc.es/inb/ga4gh/ga4gh-jaxrs-passport-clearing.git
>cd ga4gh-jaxrs-passport-clearing
>mvn install
```
The passport-clearinghouse-0.0.1.jar will be generated in the ga4gh-jaxrs-passport-clearing/target/ directory

## Import the library from the BSC maven repository

To include the library into a maven project (pom.xml):

```xml
    <dependencies>
        <dependency>
            <groupId>es.bsc.inb.ga4gh</groupId>
            <artifactId>passport-clearinghouse</artifactId>
            <version>0.0.1</version>
        </dependency>
    </dependencies>
    <repositories>
        <repository>
            <id>gitlab-bsc-maven</id>
            <url>https://inb.bsc.es/maven</url>
        </repository>
    </repositories>
```

## OIDC Provider configuration

The library either use standard WildFly /WEB-INF/oidc.json format:

```json
{
  "provider-url" : "https://beacons.bsc.es/auth/realms/beacon",
  "client-id" : "beacon",
  "verify-token-audience" : true
}
```
Or provide the environment valiables:

- CH_OIDC_ENDPOINT=https://beacons.bsc.es/auth/realms/beacon
- CH_CLIENT_ID=beacon
- CH_CLIENT_SECRET=mysecret
- CH_VERIFY_AUDIENCE=true

## Using the Clearinghouse

The usage of the library is very simple:

You may @Inject the OpenIdContext to get an access to the OIDC tokens:

```java
@Inject
private OpenIdContext oidc;

...
    final AccessToken token = oidc.getAccessToken();
    if (token != null) {
        final Object passport = token.getClaim("ga4gh_passport_v1");
        if (passport instanceof JsonArray visas) {
```
Note that there always be an OpenIdContext, but if no valid token was found in the "Authorization" header, returned  token will be null. Even though the "ga4gh_passport_v1" claim contains encoded GA4GH Visas, OpenIdContext has "cleaned" visas - just plain visas' pauloads (when validation succeeds).



