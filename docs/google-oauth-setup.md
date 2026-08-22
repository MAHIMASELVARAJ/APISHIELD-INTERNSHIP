# Google OAuth setup for APIShield

1. Open Google Cloud Console.
2. Create or select a project.
3. Go to APIs & Services > OAuth consent screen.
4. Choose External and complete the required app information.
5. Go to APIs & Services > Credentials.
6. Click Create Credentials > OAuth client ID.
7. Choose Web application.
8. Add this authorized redirect URI:
   - http://127.0.0.1:5000/google-authorize
9. Copy the Client ID and Client Secret.
10. Open the project .env file and set:
   - GOOGLE_CLIENT_ID=your_client_id
   - GOOGLE_CLIENT_SECRET=your_client_secret
   - GOOGLE_REDIRECT_URI=http://127.0.0.1:5000/google-authorize
11. Restart the Flask app.
12. Open http://127.0.0.1:5000/login and click Continue with Google.
