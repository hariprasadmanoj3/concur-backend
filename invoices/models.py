from django.db import models

class ConcurToken(models.Model):
    user_id       = models.CharField(max_length=255, unique=True)
    access_token  = models.TextField()
    refresh_token = models.TextField()
    geolocation   = models.URLField()
    expires_at    = models.DateTimeField()

    def __str__(self):
        return f"Token: {self.user_id}"