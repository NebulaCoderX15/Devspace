function createotp(){
    return Math.floor(100000 + Math.random() * 900000);
}


function sendotp(otp  ){

    return `<!DOCTYPE html>
    <html lang="en">
    <head>
        <meta charset="UTF-8" />
        <meta name="viewport" content="width=device-width, initial-scale=1.0" />
        <title>Document</title>
    </head>
    <body>
        <h1>OTP Verification</h1>
        <p>Your OTP is: <strong>${otp}</strong></p>
        <p>Please use this OTP to verify your account. It will expire in 10 minutes.</p>
    </body>
    </html>`
}
        
    
export default { createotp, sendotp };