const express = require('express');
const axios = require('axios');
const crypto = require('crypto');
const dotenv = require('dotenv');
const cors = require('cors');
const uniqid = require('uniqid');

// .env फ़ाइल से वेरिएबल्स लोड करें
dotenv.config();

const app = express();
const PORT = process.env.PORT || 3000;

// PhonePe क्रेडेंशियल्स
const MERCHANT_ID = process.env.PHONEPE_MERCHANT_ID;
const SALT_KEY = process.env.PHONEPE_SALT_KEY;
const SALT_INDEX = parseInt(process.env.PHONEPE_SALT_INDEX);
const PHONEPE_HOST_URL = process.env.PHONEPE_HOST_URL;

// आपके अपने URLs (!!! इन्हें .env फ़ाइल में सेट करें !!!)
const YOUR_BACKEND_URL = process.env.YOUR_BACKEND_URL;
const YOUR_FRONTEND_URL = process.env.YOUR_FRONTEND_URL;

// मिडलवेयर
app.use(cors());
app.use(express.json());

// =======================================================
// एंडपॉइंट 1: पेमेंट शुरू करें (आपका SCRIPT_URL)
// =======================================================
app.post('/create-payment', async (req, res) => {
    
    // यह वह डेटा है जो आपका फ्रंटएंड JS भेज रहा है
    // { data: { ... } }
    const orderData = req.body.data;
    
    if (!orderData) {
        return res.status(400).json({ status: 'ERROR', message: 'Invalid request body' });
    }

    try {
        // --- 1. डेटा तैयार करें ---
        
        // एक यूनिक ट्रांसक्शन ID बनाएँ (हमेशा नया होना चाहिए)
        const merchantTransactionId = uniqid('TXN-'); 
        
        // PhonePe को राशि पैसों में चाहिए (जैसे: ₹199.50 -> 19950)
        const amountInPaise = Math.round(orderData.amount_paid * 100);

        // वह URL जहाँ यूज़र पेमेंट के बाद वापस आएगा
        // हम इस पेज पर पेमेंट की स्थिति की जाँच करेंगे
        const frontendRedirectUrl = `${YOUR_FRONTEND_URL}/thankyou.html?merchantTransactionId=${merchantTransactionId}`;

        // वह URL जहाँ PhonePe सर्वर-टू-सर्वर पुष्टि भेजेगा (वेबहुक)
        const serverCallbackUrl = `${YOUR_BACKEND_URL}/webhook/phonepe`;

        // --- 2. PhonePe के लिए पेलोड बनाएँ ---
        const payload = {
            merchantId: MERCHANT_ID,
            merchantTransactionId: merchantTransactionId,
            merchantUserId: orderData.customer_details.customer_id || uniqid('MUID-'), // MUID-XXXX
            amount: amountInPaise,
            redirectUrl: frontendRedirectUrl,
            redirectMode: "POST", // महत्वपूर्ण: इसे "POST" ही रखें
            callbackUrl: serverCallbackUrl,
            mobileNumber: orderData.customer_details.customer_phone,
            paymentInstrument: {
                type: "PAY_PAGE"
            }
        };

        // --- 3. पेलोड को Base64 में एन्कोड करें ---
        const payloadBase64 = Buffer.from(JSON.stringify(payload)).toString('base64');

        // --- 4. X-VERIFY सिग्नेचर बनाएँ ---
        // X-VERIFY = SHA256(payloadBase64 + "/pg/v1/pay" + SALT_KEY) + "###" + SALT_INDEX
        const stringToHash = payloadBase64 + "/pg/v1/pay" + SALT_KEY;
        const sha256 = crypto.createHash('sha256').update(stringToHash).digest('hex');
        const xVerify = sha256 + "###" + SALT_INDEX;

        // --- 5. PhonePe को API रिक्वेस्ट भेजें ---
        console.log('Sending request to PhonePe...');
        const response = await axios.post(
            `${PHONEPE_HOST_URL}/pay`, 
            { request: payloadBase64 },
            {
                headers: {
                    'Content-Type': 'application/json',
                    'X-VERIFY': xVerify
                }
            }
        );

        // --- 6. PhonePe से मिले जवाब को हैंडल करें ---
        console.log('PhonePe Response:', JSON.stringify(response.data, null, 2));

        if (response.data.success) {
            const redirectUrl = response.data.data.instrumentResponse.redirectInfo.url;
            
            // (!!!) यहाँ अपना ऑर्डर अपने डेटाबेस में "PENDING" स्थिति के साथ सेव करें
            // उदा: saveOrderToDB(merchantTransactionId, orderData, 'PENDING');
            
            // फ्रंटएंड को रीडायरेक्ट URL भेजें
            res.json({
                status: 'OK',
                redirectUrl: redirectUrl
            });
        } else {
            console.error('PhonePe API Error:', response.data.message);
            res.status(500).json({ 
                status: 'ERROR', 
                message: response.data.message || 'Payment initiation failed' 
            });
        }

    } catch (error) {
        console.error('Error in /create-payment:', error.response ? error.response.data : error.message);
        res.status(500).json({ 
            status: 'ERROR', 
            message: 'An internal server error occurred' 
        });
    }
});

// =======================================================
// एंडपॉइंट 2: PhonePe वेबहुक (S2S Callback)
// =======================================================
app.post('/webhook/phonepe', async (req, res) => {
    
    console.log('Webhook received...');

    try {
        // PhonePe से मिला X-VERIFY हेडर
        const xVerify = req.headers['x-verify'];

        // PhonePe से मिला Base64 पेलोड
        // नोट: PhonePe का वेबहुक { "response": "base64_payload" } फॉर्मेट में आता है
        const payloadBase64 = req.body.response;

        if (!payloadBase64 || !xVerify) {
             console.warn('Webhook: Invalid request');
             return res.status(400).send('Invalid request');
        }

        // --- 1. वेबहुक को वैलिडेट करें ---
        // सिग्नेचर = SHA256(payloadBase64 + SALT_KEY) + "###" + SALT_INDEX
        const stringToHash = payloadBase64 + SALT_KEY;
        const sha256 = crypto.createHash('sha256').update(stringToHash).digest('hex');
        const calculatedVerify = sha256 + "###" + SALT_INDEX;
        
        if (xVerify !== calculatedVerify) {
            console.warn('Webhook: Invalid signature!');
            return res.status(401).send('Invalid signature');
        }
        
        // --- 2. पेलोड को डीकोड करें ---
        const jsonResponse = JSON.parse(Buffer.from(payloadBase64, 'base64').toString());
        console.log('Decoded Webhook Payload:', JSON.stringify(jsonResponse, null, 2));

        const status = jsonResponse.code;
        const merchantTransactionId = jsonResponse.data.merchantTransactionId;

        // --- 3. डेटाबेस में ऑर्डर की स्थिति अपडेट करें ---
        if (status === 'PAYMENT_SUCCESS') {
            console.log(`Payment SUCCESS for ${merchantTransactionId}`);
            // (!!!) यहाँ अपना डेटाबेस अपडेट करें
            // उदा: updateOrderStatusInDB(merchantTransactionId, 'PAID');
            
            // (!!!) यहाँ META PIXEL 'Purchase' इवेंट भेजें (S2S)
            // fbq('track', 'Purchase', ...);

        } else if (status === 'PAYMENT_FAILED') {
            console.log(`Payment FAILED for ${merchantTransactionId}`);
            // (!!!) यहाँ अपना डेटाबेस अपडेट करें
            // उदा: updateOrderStatusInDB(merchantTransactionId, 'FAILED');
            
        } else {
             console.log(`Payment status ${status} for ${merchantTransactionId}`);
        }

        // PhonePe को 200 OK भेजें ताकि वह वेबहुक भेजना बंद कर दे
        res.status(200).send('Webhook received successfully');

    } catch (error) {
        console.error('Error in /webhook/phonepe:', error.message);
        res.status(500).send('An internal server error occurred');
    }
});

// =======================================================
// एंडपॉइंट 3: पेमेंट की स्थिति की जाँच करें (थैंक यू पेज के लिए)
// =======================================================
app.get('/check-status/:transactionId', async (req, res) => {
    
    const { transactionId } = req.params;

    if (!transactionId) {
        return res.status(400).json({ status: 'ERROR', message: 'Transaction ID is required' });
    }

    try {
        // --- 1. X-VERIFY सिग्नेचर बनाएँ ---
        // X-VERIFY = SHA256(`/pg/v1/status/${MERCHANT_ID}/${transactionId}` + SALT_KEY) + "###" + SALT_INDEX
        const apiEndpoint = `/pg/v1/status/${MERCHANT_ID}/${transactionId}`;
        const stringToHash = apiEndpoint + SALT_KEY;
        const sha256 = crypto.createHash('sha256').update(stringToHash).digest('hex');
        const xVerify = sha256 + "###" + SALT_INDEX;

        // --- 2. PhonePe से स्थिति की जाँच करें ---
        console.log(`Checking status for ${transactionId}...`);
        const response = await axios.get(
            `${PHONEPE_HOST_URL}${apiEndpoint}`,
            {
                headers: {
                    'Content-Type': 'application/json',
                    'X-VERIFY': xVerify,
                    'X-MERCHANT-ID': MERCHANT_ID
                }
            }
        );

        // --- 3. जवाब वापस भेजें ---
        console.log('Status Check Response:', JSON.stringify(response.data, null, 2));

        if (response.data.success) {
            // फ्रंटएंड को पूरा डेटा भेजें
            res.json({ 
                status: 'OK', 
                data: response.data 
            });
        } else {
            res.status(404).json({ 
                status: 'ERROR', 
                message: response.data.message || 'Failed to get status' 
            });
        }

    } catch (error) {
        console.error('Error in /check-status:', error.response ? error.response.data : error.message);
        res.status(500).json({ 
            status: 'ERROR', 
            message: 'An internal server error occurred' 
        });
    }
});


// सर्वर शुरू करें
app.listen(PORT, () => {
    console.log(`Server running on port ${PORT}`);
    console.log('Verify your .env variables:');
    console.log('BACKEND URL:', YOUR_BACKEND_URL);
    console.log('FRONTEND URL:', YOUR_FRONTEND_URL);
});