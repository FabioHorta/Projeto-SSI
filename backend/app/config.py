
# function to read the .env variables
from pydantic_settings import BaseSettings, SettingsConfigDict

class Settings(BaseSettings):
    postgres_db: str
    postgres_user: str
    postgres_password: str
    postgres_port: int = 55432 # if there isn't a port it uses 55432
    minio_root_user: str
    minio_root_password: str
    minio_api_port: int = 9000
    minio_console_port: int = 9001

    # default value 
    postgres_host: str = "localhost"

    model_config = SettingsConfigDict(env_file="../.env") # path of the .env file

settings = Settings()