namespace AspNetCoreAISecurity.Domain.Enums;

public enum PiiCategory
{
    Name,
    Email,
    PhoneNumber,
    Address,
    NationalId,
    CreditCard,
    BankAccount,
    MedicalInfo,
    ApiKey,
    Password,
    JwtToken,
    ConnectionString,
    InternalUrl,
    StackTrace,
    DatabaseDetail,
    Custom
}
