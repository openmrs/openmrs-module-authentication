/**
 * The contents of this file are subject to the OpenMRS Public License
 * Version 1.0 (the "License"); you may not use this file except in
 * compliance with the License. You may obtain a copy of the License at
 * http://license.openmrs.org
 * <p>
 * Software distributed under the License is distributed on an "AS IS"
 * basis, WITHOUT WARRANTY OF ANY KIND, either express or implied. See the
 * License for the specific language governing rights and limitations
 * under the License.
 * <p>
 * Copyright (C) OpenMRS, LLC.  All Rights Reserved.
 */
package org.openmrs.module.authentication.web;

import dev.samstevens.totp.code.CodeGenerator;
import dev.samstevens.totp.code.DefaultCodeGenerator;
import dev.samstevens.totp.code.DefaultCodeVerifier;
import dev.samstevens.totp.code.HashingAlgorithm;
import dev.samstevens.totp.qr.QrData;
import dev.samstevens.totp.qr.QrGenerator;
import dev.samstevens.totp.qr.ZxingPngQrGenerator;
import dev.samstevens.totp.secret.DefaultSecretGenerator;
import dev.samstevens.totp.time.SystemTimeProvider;
import dev.samstevens.totp.time.TimeProvider;
import dev.samstevens.totp.util.Utils;
import org.apache.commons.lang.StringUtils;
import org.openmrs.User;
import org.openmrs.api.APIAuthenticationException;
import org.openmrs.api.context.Authenticated;
import org.openmrs.api.context.BasicAuthenticated;
import org.openmrs.api.context.Context;
import org.openmrs.api.context.ContextAuthenticationException;
import org.openmrs.module.authentication.AuthenticationCredentials;
import org.openmrs.module.authentication.AuthenticationUtil;
import org.openmrs.module.authentication.EnrollmentException;
import org.openmrs.module.authentication.UserLogin;
import org.openmrs.util.PrivilegeConstants;
import org.openmrs.util.Security;

import javax.servlet.http.HttpServletRequest;
import javax.servlet.http.HttpSession;
import java.util.HashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Properties;
import java.util.concurrent.TimeUnit;

/**
 * This supports configuring and validating against a TOTP provider using something like Google Authenticator
 * See: <a href="https://github.com/samdjstevens/java-totp">https://github.com/samdjstevens/java-totp</a>
 */
public class TotpAuthenticationScheme extends WebAuthenticationScheme implements EnrollableAuthenticationScheme {

	// Configuration properties for secret and code
	public static final String SECRET_LENGTH = "secretLength";
	public static final String HASHING_ALGORITHM = "hashingAlgorithm";
	public static final String QR_CODE_ISSUER = "qrCodeIssuer";
	public static final String CODE_LENGTH = "codeLength";
	public static final String CODE_VALIDITY_PERIOD = "codeValidityPeriod";
	public static final String ALLOWED_DISCREPANCY = "allowedDiscrepancy";
	public static final String ENROLLMENT_WINDOW_SECONDS = "enrollmentWindowSeconds";

	// Configuration properties for login page
	public static final String LOGIN_PAGE = "loginPage";
	public static final String CODE_PARAM = "codeParam";
	public static final String CODE_HEADER = "codeHeader";
	
	// Session attribute key to temporarily store the secret during enrollment
	public static final String PENDING_ENROLLMENT_SECRET = "pending_enrollment_totp_secret";
	public static final String PENDING_ENROLLMENT_TIME = "pending_enrollment_totp_time";
	
	private int secretLength;
	private HashingAlgorithm hashingAlgorithm;
	private String qrCodeIssuer;
	private int codeLength;
	private int codeValidityPeriod;
	private int allowedDiscrepancy;
	private String loginPage;
	private String codeParam;
	private String codeHeader;
	private int enrollmentWindowSeconds;

	@Override
	public void configure(String schemeId, Properties config) {
		super.configure(schemeId, config);
		secretLength = AuthenticationUtil.getInteger(config.getProperty(SECRET_LENGTH), 32);
		hashingAlgorithm = HashingAlgorithm.valueOf(config.getProperty(HASHING_ALGORITHM, "SHA1"));
		qrCodeIssuer = config.getProperty(QR_CODE_ISSUER, "OpenMRS");
		codeLength = AuthenticationUtil.getInteger(config.getProperty(CODE_LENGTH), 6);
		codeValidityPeriod = AuthenticationUtil.getInteger(config.getProperty(CODE_VALIDITY_PERIOD), 30);
		allowedDiscrepancy = AuthenticationUtil.getInteger(config.getProperty(ALLOWED_DISCREPANCY), 2);
		loginPage = config.getProperty(LOGIN_PAGE, "/loginTotp.page");
		codeParam = config.getProperty(CODE_PARAM, "code");
		codeHeader = config.getProperty(CODE_HEADER, "X-Totp-Code");
		enrollmentWindowSeconds = AuthenticationUtil.getInteger(config.getProperty(ENROLLMENT_WINDOW_SECONDS), 120);
	}

	@Override
	public boolean isUserConfigurationRequired(User user) {
		return StringUtils.isBlank(user.getUserProperty(getSecretUserPropertyName()));
	}

	@Override
	protected Authenticated authenticate(AuthenticationCredentials credentials, UserLogin userLogin) {
		// Ensure the credentials provided are of the expected type
		if (!(credentials instanceof TotpAuthenticationScheme.TotpCredentials)) {
			throw new ContextAuthenticationException("authentication.error.incorrectCredentialsForScheme");
		}
		TotpAuthenticationScheme.TotpCredentials c = (TotpAuthenticationScheme.TotpCredentials) credentials;

		if (c.user == null) {
			throw new ContextAuthenticationException("authentication.error.candidateUserRequired");
		}
		if (StringUtils.isBlank(c.code)) {
			throw new ContextAuthenticationException("authentication.error.codeRequired");
		}
		if (userLogin.getUser() != null && !userLogin.getUser().equals(c.user)) {
			throw new ContextAuthenticationException("authentication.error.userDiffersFromCandidateUser");
		}
		String userSecret = c.user.getUserProperty(getSecretUserPropertyName());
		if (StringUtils.isBlank(userSecret)) {
			throw new ContextAuthenticationException("authentication.error.noSecretConfiguredForUser");
		}
		String decodedSecret = Security.decrypt(userSecret);
		if (!verifyCode(decodedSecret, c.code)) {
			throw new ContextAuthenticationException("authentication.error.invalidCredentials");
		}

		return new BasicAuthenticated(c.user, credentials.getAuthenticationScheme());
	}

	@Override
	public String getChallengeUrl(AuthenticationSession session) {
		return loginPage;
	}

	@Override
	public AuthenticationCredentials getCredentials(AuthenticationSession session) {
		AuthenticationCredentials credentials = session.getUserLogin().getUnvalidatedCredentials(getSchemeId());
		if (credentials != null) {
			return credentials;
		}
		String code = session.getRequestParam(codeParam);
		if (StringUtils.isBlank(code)) {
			code = session.getRequestHeader(codeHeader);
		}
		if (StringUtils.isNotBlank(code)) {
			User candidateUser = session.getUserLogin().getUser();
			credentials = new TotpAuthenticationScheme.TotpCredentials(candidateUser, code);
			session.getUserLogin().addUnvalidatedCredentials(credentials);
			return credentials;
		}
		return null;
	}

	/**
	 * @return the name of the user property that stores the secret configured for this scheme
	 */
	public String getSecretUserPropertyName() {
		return "authentication." + getSchemeId() + ".secret";
	}

	/**
	 * @return a new secret that can be assigned to a user account and used to generate codes
	 */
	public String generateSecret() {
		return new DefaultSecretGenerator(secretLength).generate();
	}

	/**
	 * @param secret the secret to generate the QR code for
	 * @param label the label to associate with the QR code in the app (typically username)
	 * @return a url string that will render to a QR code in the browser for the given secret
	 */
	public String generateQrCodeUriForSecret(String secret, String label) {
		QrData data = new QrData.Builder()
				.label(label)
				.secret(secret)
				.issuer(Context.getMessageSourceService().getMessage(qrCodeIssuer))
				.algorithm(hashingAlgorithm)
				.digits(codeLength)
				.period(codeValidityPeriod)
				.build();
		try {
			QrGenerator generator = new ZxingPngQrGenerator();
			byte[] imageData = generator.generate(data);
			String mimeType = generator.getImageMimeType();
			return Utils.getDataUriForImage(imageData, mimeType);
		}
		catch (Exception e) {
			throw new RuntimeException("An error occurred generating the QR Code", e);
		}
	}

	/**
	 * @param secret the user assigned secret
	 * @param code the code to verify
	 * @return true if the entered code is valid for the given secret
	 */
	public boolean verifyCode(String secret, String code) {
		if (code != null) {
			code = StringUtils.deleteWhitespace(code);
		}
		TimeProvider timeProvider = new SystemTimeProvider();
		CodeGenerator codeGenerator = new DefaultCodeGenerator(hashingAlgorithm, codeLength);
		DefaultCodeVerifier verifier = new DefaultCodeVerifier(codeGenerator, timeProvider);
		verifier.setTimePeriod(codeValidityPeriod);
		verifier.setAllowedTimePeriodDiscrepancy(allowedDiscrepancy);
		return verifier.isValidCode(secret, code);
	}

	/**
	 * Credentials inner class, to enable access and visibility of credential details to be limited to scheme
	 */
	public class TotpCredentials implements AuthenticationCredentials {

		protected final User user;
		protected final String code;

		@Override
		public String getAuthenticationScheme() {
			return getSchemeId();
		}

		protected TotpCredentials(User user, String code) {
			this.user = user;
			this.code = code;
		}

		@Override
		public String getClientName() {
			return user == null ? null : user.getUsername();
		}
	}
	
	/**
	 * Generates a new TOTP secret and a QR code URI, then stashes the secret in the HTTP session for verification.
	 */
	@Override
	public Map<String, Object> initiateEnrollment(HttpServletRequest request) throws EnrollmentException {
		User user = Context.getAuthenticatedUser();
		
		if (user == null) {
			throw new APIAuthenticationException("authentication.error.mustBeAuthenticatedToEnroll");
		}
		
		if (!isUserConfigurationRequired(user)){
			throw new EnrollmentException("authentication.error.secretAlreadyConfigured");
		}
		
		String secret = generateSecret();
		String qrCodeUri = generateQrCodeUriForSecret(secret, user.toString());
		
		request.getSession().setAttribute(PENDING_ENROLLMENT_SECRET, secret);
		request.getSession().setAttribute(PENDING_ENROLLMENT_TIME, System.currentTimeMillis());
		
		Map<String, Object> response = new HashMap<>();
		response.put("secret", secret);
		response.put("qrCodeUri", qrCodeUri);
		return response;
	}
	
	/**
	 * Verifies the submitted TOTP code against the stashed session secret, and on success,
	 * encrypts and saves the secret permanently to the user properties.
	 */
	@Override
	public void verifyEnrollment(Map<String, Object> payload, HttpServletRequest request) throws EnrollmentException {
		User user = Context.getAuthenticatedUser();
		
		if (user == null) {
			throw new APIAuthenticationException("authentication.error.mustBeAuthenticatedToEnroll");
		}
		
		if (!isUserConfigurationRequired(user)){
			throw new EnrollmentException("authentication.error.secretAlreadyConfigured");
		}
		
		String temporarySavedSecret = (String) request.getSession().getAttribute(PENDING_ENROLLMENT_SECRET);
		
		if (temporarySavedSecret == null) {
			throw new EnrollmentException("authentication.error.noPendingEnrollmentTotpSecretFound");
		}
		
		Long initiationTime = (Long) request.getSession().getAttribute(PENDING_ENROLLMENT_TIME);
		long maxLifetimeForSecret = TimeUnit.SECONDS.toMillis(enrollmentWindowSeconds);
		boolean isExpired = (initiationTime == null || (System.currentTimeMillis() - initiationTime) > maxLifetimeForSecret);
		
		if (isExpired) {
			request.getSession().removeAttribute(PENDING_ENROLLMENT_SECRET);
			request.getSession().removeAttribute(PENDING_ENROLLMENT_TIME);
			throw new EnrollmentException("authentication.error.secretAlreadyExpired");
		}
		
		Object rawCode = payload.get("code");
		if (rawCode == null || StringUtils.isBlank(rawCode.toString())) {
			throw new EnrollmentException("authentication.error.requiredVerificationCode");
		}
		
		boolean isValidCode = verifyCode(temporarySavedSecret, rawCode.toString());
		if (!isValidCode) {
			throw new EnrollmentException("authentication.error.invalidCodeEntered");
		}
		
		saveSecret(user, temporarySavedSecret);
		
		// Remove temporary enrollment data from the session once the secret has been verified
		// and persisted, preventing the same enrollment attempt from being reused.
		request.getSession().removeAttribute(PENDING_ENROLLMENT_SECRET);
		request.getSession().removeAttribute(PENDING_ENROLLMENT_TIME);
	}
	
	protected void saveSecret(User user, String secret) {
		String encryptedSecret = Security.encrypt(secret);
		saveSecretToUserProperties(user, encryptedSecret);
	}
	
	protected void saveSecretToUserProperties(User user, String encryptedSecret) {
		Context.getUserService().setUserProperty(user, getSecretUserPropertyName(), encryptedSecret);
	}
	
	/**
	 * Verifies the current TOTP code from the configured header and removes the user's configured
	 * TOTP secret by un-enrolling them from TOTP two-factor authentication.
	 * Also, removes any in-progress pending enrollment session attributes.
	 */
	@Override
	public void removeEnrollment(HttpServletRequest request) throws EnrollmentException {
		User user = Context.getAuthenticatedUser();
		if (user == null) {
			throw new APIAuthenticationException("authentication.error.mustBeAuthenticatedToEnroll");
		}
		
		Locale locale = Context.getLocale();
		Context.addProxyPrivilege(PrivilegeConstants.GET_USERS);
		try {
			Context.refreshAuthenticatedUser();
		} finally {
			Context.removeProxyPrivilege(PrivilegeConstants.GET_USERS);
			Context.setLocale(locale);
		}
		
		user = Context.getAuthenticatedUser();
		
		if (isUserConfigurationRequired(user)) {
			throw new EnrollmentException("authentication.error.noSecretConfiguredForUser");
		}
		
		String headerName = StringUtils.isNotBlank(codeHeader) ? codeHeader : "X-Totp-Code";
		String code = request == null ? null : request.getHeader(headerName);
		
		if (StringUtils.isBlank(code)) {
			throw new EnrollmentException("authentication.error.requiredVerificationCode");
		}
		
		if (!verifyCode(Security.decrypt(user.getUserProperty(getSecretUserPropertyName())), code)) {
			throw new EnrollmentException("authentication.error.invalidCodeEntered");
		}
		
		removeSecretFromUserProperties(user);
		
		if (request != null) {
			HttpSession session = request.getSession(false);
			if (session != null) {
				session.removeAttribute(PENDING_ENROLLMENT_SECRET);
				session.removeAttribute(PENDING_ENROLLMENT_TIME);
			}
		}
	}
	
	protected void removeSecretFromUserProperties(User user) {
		Context.getUserService().removeUserProperty(user, getSecretUserPropertyName());
	}
}
