// The official image executes this in mongosh on first initialization.
const { VIO_MONGO_API_USERNAME: user, VIO_MONGO_API_PASSWORD: pwd } = process.env;
if (!user || !pwd) throw new Error('Missing local API database credentials');

db.getSiblingDB('vio').createUser({ user, pwd, roles: [] });
