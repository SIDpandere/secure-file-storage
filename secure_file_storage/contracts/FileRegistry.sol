// SPDX-License-Identifier: MIT
pragma solidity ^0.8.0;

/**
 * FileRegistry.sol
 * Records encrypted file hashes on-chain with uploader wallet address.
 * Deployed on Ganache local testnet.
 */
contract FileRegistry {
    struct FileRecord {
        uint256 index;
        uint256 timestamp;
        string  fileName;
        string  fileHash;       // SHA-256 of the encrypted file
        address uploader;       // MetaMask wallet address of uploader
        string  uploaderUser;   // App username
    }

    FileRecord[] public records;

    event FileRegistered(
        uint256 indexed index,
        string  fileName,
        string  fileHash,
        address indexed uploader,
        string  uploaderUser,
        uint256 timestamp
    );

    /**
     * Register a new file record on-chain.
     */
    function registerFile(
        string memory _fileName,
        string memory _fileHash,
        string memory _uploaderUser
    ) public returns (uint256) {
        uint256 idx = records.length;
        records.push(FileRecord({
            index:        idx,
            timestamp:    block.timestamp,
            fileName:     _fileName,
            fileHash:     _fileHash,
            uploader:     msg.sender,
            uploaderUser: _uploaderUser
        }));
        emit FileRegistered(idx, _fileName, _fileHash, msg.sender, _uploaderUser, block.timestamp);
        return idx;
    }

    /**
     * Get total number of records.
     */
    function getRecordCount() public view returns (uint256) {
        return records.length;
    }

    /**
     * Get a record by index.
     */
    function getRecord(uint256 _index) public view returns (
        uint256 index,
        uint256 timestamp,
        string memory fileName,
        string memory fileHash,
        address uploader,
        string memory uploaderUser
    ) {
        require(_index < records.length, "Index out of range");
        FileRecord storage r = records[_index];
        return (r.index, r.timestamp, r.fileName, r.fileHash, r.uploader, r.uploaderUser);
    }

    /**
     * Verify a file hash matches the on-chain record.
     */
    function verifyFile(uint256 _index, string memory _fileHash) public view returns (bool) {
        require(_index < records.length, "Index out of range");
        return keccak256(bytes(records[_index].fileHash)) == keccak256(bytes(_fileHash));
    }
}
