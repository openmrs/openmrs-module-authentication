package org.openmrs.module.authentication.web;

import org.apache.commons.lang.StringUtils;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.openmrs.User;
import org.openmrs.api.APIAuthenticationException;
import org.openmrs.api.UserService;
import org.openmrs.api.context.AuthenticationScheme;
import org.openmrs.api.context.BasicAuthenticated;
import org.openmrs.api.context.Context;
import org.openmrs.api.context.ServiceContext;
import org.openmrs.api.context.UserContext;
import org.openmrs.module.authentication.AuthenticationConfig;
import org.openmrs.module.authentication.AuthenticationCredentials;
import org.openmrs.module.authentication.EnrollmentException;
import org.openmrs.module.authentication.TestAuthenticationCredentials;
import org.openmrs.module.authentication.UserLogin;
import org.openmrs.module.authentication.UserLoginTracker;
import org.openmrs.module.authentication.web.controller.TwoFactorEnrollmentController;
import org.openmrs.module.authentication.web.mocks.MockAuthenticationSession;
import org.openmrs.module.authentication.web.mocks.MockTotpAuthenticationScheme;
import org.openmrs.module.authentication.web.mocks.MockTwoFactorAuthenticationScheme;
import org.openmrs.module.webservices.rest.SimpleObject;
import org.openmrs.module.webservices.rest.web.response.ResourceDoesNotSupportOperationException;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpSession;

import java.lang.reflect.Proxy;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.TimeUnit;

import static org.hamcrest.MatcherAssert.assertThat;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertThrows;

public class TotpAuthenticationSchemeTest extends BaseWebAuthenticationTest {

	MockAuthenticationSession authenticationSession;
	MockHttpSession session;
	MockHttpServletRequest request;
	MockTotpAuthenticationScheme authenticationScheme;
	User candidateUser;
	UserLogin userLogin;

	@BeforeEach
	@Override
	public void setup() {
		super.setup();
		UserService mockUserService = (UserService) Proxy.newProxyInstance(
				UserService.class.getClassLoader(),
				new Class[] { UserService.class },
				(proxy, method, args) -> {
					if ("setUserProperty".equals(method.getName())) {
						User u = (User) args[0];
						String k = (String) args[1];
						String v = (String) args[2];
						u.setUserProperty(k, v);
					}
					return null;
				}
		);
		ServiceContext.getInstance().setUserService(mockUserService);
		
		AuthenticationConfig.setProperty("authentication.scheme", "totp");
		AuthenticationConfig.setProperty("authentication.scheme.totp.type", MockTotpAuthenticationScheme.class.getName());
		AuthenticationConfig.setProperty("authentication.scheme.totp.config.loginPage", "/loginTotp.page");
		AuthenticationConfig.setProperty("authentication.scheme.totp.config.codeParam", "code");
		setRuntimeProperties(AuthenticationConfig.getConfig());
		session = newSession();
		request = newPostRequest("192.168.1.1", "/login");
		request.setSession(session);
		candidateUser = new User();
		candidateUser.setUsername("testing");
		authenticationSession = new MockAuthenticationSession(request, newResponse());
		userLogin = authenticationSession.getUserLogin();
		userLogin.addUnvalidatedCredentials(new TestAuthenticationCredentials("test", candidateUser));
		userLogin.authenticationSuccessful("test", new BasicAuthenticated(candidateUser, "test"));
		UserLoginTracker.setLoginOnThread(userLogin);
		AuthenticationScheme scheme = AuthenticationConfig.getAuthenticationScheme();
		assertThat(scheme.getClass(), equalTo(MockTotpAuthenticationScheme.class));
		authenticationScheme = (MockTotpAuthenticationScheme) scheme;
	}

	@AfterEach
	@Override
	public void teardown() {
		UserLoginTracker.removeLoginFromThread();
	}

	private AuthenticationCredentials getCredentials(String paramCode, String headerCode) {
		MockHttpServletRequest req = newPostRequest("192.168.1.1", "/login");
		if (paramCode != null) {
			req.setParameter("code", paramCode);
		}
		if (headerCode != null) {
			req.addHeader("X-Totp-Code", headerCode);
		}
		req.setSession(session);
		return authenticationScheme.getCredentials(new MockAuthenticationSession(req, newResponse()));
	}

	@Test
	public void shouldReturnNullIfNeitherParamNorHeaderPresent() {
		assertThat(getCredentials(null, null), nullValue());
	}

	@Test
	public void shouldGetCredentialsFromRequestParam() {
		AuthenticationCredentials credentials = getCredentials("123456", null);
		assertThat(credentials, notNullValue());
		assertThat(credentials.getClientName(), equalTo("testing"));
		assertThat(credentials.getAuthenticationScheme(), equalTo("totp"));
	}

	@Test
	public void shouldGetCredentialsFromHeader() {
		AuthenticationCredentials credentials = getCredentials(null, "123456");
		assertThat(credentials, notNullValue());
		assertThat(credentials.getClientName(), equalTo("testing"));
		assertThat(credentials.getAuthenticationScheme(), equalTo("totp"));
	}

	@Test
	public void shouldPreferParamOverHeader() {
		AuthenticationCredentials credentials = getCredentials("fromParam", "fromHeader");
		assertThat(credentials, notNullValue());
		TotpAuthenticationScheme.TotpCredentials tc = (TotpAuthenticationScheme.TotpCredentials) credentials;
		assertThat(tc.code, equalTo("fromParam"));
	}

	@Test
	public void shouldUseConfiguredHeaderName() {
		AuthenticationConfig.setProperty("authentication.scheme.totp.config.codeHeader", "X-Custom-Otp");
		setRuntimeProperties(AuthenticationConfig.getConfig());
		MockTotpAuthenticationScheme customScheme = (MockTotpAuthenticationScheme) AuthenticationConfig.getAuthenticationScheme();

		MockHttpServletRequest req = newPostRequest("192.168.1.1", "/login");
		req.addHeader("X-Custom-Otp", "123456");
		req.setSession(session);
		AuthenticationCredentials credentials = customScheme.getCredentials(new MockAuthenticationSession(req, newResponse()));
		assertThat(credentials, notNullValue());
		assertThat(credentials.getClientName(), equalTo("testing"));
	}
	
	@Test
	public void shouldInitiateEnrollmentSuccessfully() throws EnrollmentException {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		Map<String, Object> result = authenticationScheme.initiateEnrollment(request);
		
		assertThat(result, notNullValue());
		assertThat(result.get("secret"), notNullValue());
		assertThat(result.get("qrCodeUri"), notNullValue());
		
		String sessionSecret = (String) request.getSession().getAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET);
		assertThat(sessionSecret, equalTo(result.get("secret")));
	}
	
	@Test
	public void shouldVerifyEnrollmentSuccessfully() {
		AuthenticationConfig.setProperty("authentication.scheme", "twofactor");
		AuthenticationConfig.setProperty("authentication.scheme.twofactor.type",
				MockTwoFactorAuthenticationScheme.class.getName());
		setRuntimeProperties(AuthenticationConfig.getConfig());
		
		Context.setUserContext(new MockUserContext(candidateUser));
		
		String secret = "OMRS12345678";
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET, secret);
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_TIME, System.currentTimeMillis());
		
		SimpleObject payload = new SimpleObject();
		payload.put("code", secret);
		
		TwoFactorEnrollmentController controller = new TwoFactorEnrollmentController();
		SimpleObject result = controller.verifyEnrollment("totp", payload, request);
		
		assertThat(result, notNullValue());
		assertThat(result.get("isValidCode"), equalTo(true));
		assertThat(request.getSession().getAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET), nullValue());
		
		String savedSecret = candidateUser.getUserProperty(authenticationScheme.getSecretUserPropertyName());
		assertThat(savedSecret, notNullValue());
		
		String secondaryTypes = candidateUser.getUserProperty(TwoFactorAuthenticationScheme.USER_PROPERTY_SECONDARY_TYPE);
		assertThat(secondaryTypes, equalTo("totp"));
	}
	
	@Test
	public void shouldThrowExceptionIfUnauthenticatedInInitiateEnrollment() {
		Context.setUserContext(new UserContext(null));
		
		assertThrows(APIAuthenticationException.class, () -> {
			authenticationScheme.initiateEnrollment(request);
		});
	}
	
	@Test
	public void shouldThrowExceptionIfUnauthenticatedInVerifyEnrollment() {
		Context.setUserContext(new UserContext(null));
		
		SimpleObject payload = new SimpleObject();
		payload.put("code", "123456");
		
		assertThrows(APIAuthenticationException.class, () -> {
			authenticationScheme.verifyEnrollment(payload, request);
		});
	}
	
	@Test
	public void shouldThrowExceptionIfCodeIsInvalidInVerifyEnrollment() {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		String secret = "OMRS12345678";
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET, secret);
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_TIME, System.currentTimeMillis());
		
		SimpleObject payload = new SimpleObject();
		payload.put("code", "invalid_code");
		
		assertThrows(EnrollmentException.class, () -> {
			authenticationScheme.verifyEnrollment(payload, request);
		});
	}
	
	@Test
	public void shouldThrowExceptionIfNoStashedSecretInVerifyEnrollment() {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		SimpleObject payload = new SimpleObject();
		payload.put("code", "123456");
		
		assertThrows(EnrollmentException.class, () -> {
			authenticationScheme.verifyEnrollment(payload, request);
		});
	}
	
	@Test
	public void shouldHandleUnsupportedSchemeInController() {
		AuthenticationConfig.setProperty("authentication.scheme.basic2.type", BasicWebAuthenticationScheme.class.getName());
		setRuntimeProperties(AuthenticationConfig.getConfig());
		
		TwoFactorEnrollmentController controller = new TwoFactorEnrollmentController();
		
		assertThrows(ResourceDoesNotSupportOperationException.class, () -> {
			controller.initiateEnrollment("basic2", request);
		});
	}
	
	@Test
	public void shouldThrowExceptionIfCodeIsMissing() {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		String secret = "OMRS12345678";
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET, secret);
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_TIME, System.currentTimeMillis());
		
		SimpleObject payload = new SimpleObject();
		
		assertThrows(EnrollmentException.class, () -> {
			authenticationScheme.verifyEnrollment(payload, request);
		});
	}
	
	@Test
	public void shouldVerifyEnrollmentSuccessfulWithNumericCode() throws EnrollmentException {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		String secret = "123456";
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET, secret);
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_TIME, System.currentTimeMillis());
		
		SimpleObject payload = new SimpleObject();
		payload.put("code", 123456);
		
		authenticationScheme.verifyEnrollment(payload, request);
	}
	
	@Test
	public void shouldThrowExceptionIfUserAlreadyConfiguredWithSecret() {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		candidateUser.setUserProperty(authenticationScheme.getSecretUserPropertyName(), "EXISTING_SECRET");
		
		assertThrows(EnrollmentException.class, () -> {
			authenticationScheme.initiateEnrollment(request);
		});
	}
	
	@Test
	public void shouldThrowExceptionIfSessionIsExpired() {
		Context.setUserContext(new MockUserContext(candidateUser));
		
		String secret = "OMRS12345678";
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET, secret);
		
		long expiredTime = System.currentTimeMillis() - TimeUnit.MINUTES.toMillis(3);
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_TIME, expiredTime);
		
		SimpleObject payload = new SimpleObject();
		payload.put("code", secret);
		
		assertThrows(EnrollmentException.class, () -> {
			authenticationScheme.verifyEnrollment(payload, request);
		});
	}
	
	private static class MockUserContext extends UserContext {
		private User user;
		private final User refreshedUser;
		public MockUserContext(User user) {
			this(user, user);
		}
		public MockUserContext(User staleUser, User refreshedUser) {
			super(null);
			this.user = staleUser;
			this.refreshedUser = refreshedUser;
		}
		
		@Override
		public User getAuthenticatedUser() {
			return user;
		}
		@Override
		public void refreshAuthenticatedUser() {
			user = refreshedUser;
			setLocale(Locale.ENGLISH);
		}
	}

	@Test
	public void shouldRefreshAuthenticatedUserBeforeInitiatingEnrollment() throws EnrollmentException {
		User staleUser = new User();
		staleUser.setUserProperty(authenticationScheme.getSecretUserPropertyName(), "secret-added-in-another-session");
		User refreshedUser = new User();
		Context.setUserContext(new MockUserContext(staleUser, refreshedUser));
		Map<String, Object> result = authenticationScheme.initiateEnrollment(request);
		assertThat(result.get("secret"), notNullValue());
	}

	@Test
	public void shouldRefreshAuthenticatedUserBeforeVerifyingEnrollment() {
		String secretName = authenticationScheme.getSecretUserPropertyName();
		String existingSecret = "secret-added-in-another-session";
		User staleUser = new User();
		User refreshedUser = new User();
		refreshedUser.setUserProperty(secretName, existingSecret);
		Context.setUserContext(new MockUserContext(staleUser, refreshedUser));
		String pendingSecret = "OMRS12345678";

		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_SECRET, pendingSecret);
		request.getSession().setAttribute(TotpAuthenticationScheme.PENDING_ENROLLMENT_TIME, System.currentTimeMillis());
		SimpleObject payload = new SimpleObject();
		payload.put("code", pendingSecret);

		EnrollmentException e = assertThrows(EnrollmentException.class, () -> {
			authenticationScheme.verifyEnrollment(payload, request);
		});

		assertThat(e.getMessage(), equalTo("authentication.error.secretAlreadyConfigured"));
		assertThat(refreshedUser.getUserProperty(secretName), equalTo(existingSecret));
		assertThat(StringUtils.isBlank(staleUser.getUserProperty(secretName)), equalTo(true));
	}

	@Test
	public void shouldPreserveSessionLocaleWhenRefreshingAuthenticatedUser() {
		Context.setUserContext(new MockUserContext(candidateUser, candidateUser));
		Context.getUserContext().setLocale(Locale.FRENCH);
		authenticationScheme.refreshAuthenticatedUser();
		assertThat(Context.getLocale(), equalTo(Locale.FRENCH));
	}
	
	@Test
	public void shouldAcceptVerificationCodeContainingSpaces() {
		boolean isValid = authenticationScheme.verifyCode("123456", " 123 456 ");
		assertThat(isValid, equalTo(true));
	}
}
